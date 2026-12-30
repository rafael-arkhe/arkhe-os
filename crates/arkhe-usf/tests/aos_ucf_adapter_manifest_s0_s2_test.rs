//! Testes de contrato estrutural e meta-validação (`S0–S2`) para
//! `docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json`.
//!
//! Escopo estrito desta entrega incremental:
//! - **S0 (Strict Parser):** UTF-8 estrito, rejeição de BOM, chaves duplicadas,
//!   strings fora de Unicode NFC, raiz não-objeto, decimais (`STR-019`),
//!   notação exponencial (`STR-020`), `-0` (`STR-021`) e não finitos (`STR-022`).
//! - **S1 (Schema Meta-Validation):** `META-001..012`, correção de `$id` (sem
//!   `arkhe.example`), classificação de `identityProfile.evidence_refs` como
//!   conjunto (`SET`, `C14N-B02`) e exigência de `format-assertion` (`META-008`).
//! - **S2 (Structural Validation):** `STR-001..028` (campos/objetos fechados,
//!   identificadores/inteiros seguros, timestamps RFC 3339 UTC e URIs absolutas).
//!
//! Os estágios `S3–S9` (`SEM`, `ARR`, `EXT`, `CRY`, `EPI`, `DET`) permanecem
//! explicitamente em `VALIDATION_NOT_EXECUTED`, mantendo
//! `FIXTURE_GENERATION_NOT_AUTHORIZED`, `IMPLEMENTATION_NOT_AUTHORIZED` e
//! `FREEZE_NOT_AUTHORIZED`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arkhe_usf::canonical::validate_nfc;
use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};

const UCF_MANIFEST_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json";
const EXPECTED_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v0.2/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json";
const FORMAT_ASSERTION_VOCAB: &str = "https://json-schema.org/draft/2020-12/vocab/format-assertion";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

const ROOT_REQUIRED_FIELDS: [&str; 18] = [
    "manifest_id",
    "manifest_version",
    "contract_version",
    "adapter_identity",
    "protocol_bindings",
    "transport_bindings",
    "endpoint_profiles",
    "operation_catalog",
    "resource_catalog",
    "risk_profiles",
    "identity_profiles",
    "capability_requirements",
    "evidence_profiles",
    "resource_limits",
    "recovery_profile",
    "conformance_profile",
    "declared_constraints",
    "extensions",
];

const CLOSED_OBJECT_DEFS: [&str; 15] = [
    "adapterIdentity",
    "protocolBinding",
    "transportBinding",
    "endpointProfile",
    "operation",
    "resource",
    "riskProfile",
    "identityProfile",
    "capabilityRequirement",
    "evidenceProfile",
    "resourceLimits",
    "recoveryProfile",
    "conformanceProfile",
    "declaredConstraint",
    "extensionEnvelope",
];

fn load_ucf_manifest_schema_raw() -> String {
    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_MANIFEST_SCHEMA_REL_PATH);
    fs::read_to_string(&schema_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler schema normativo AOS-UCF-ADAPTER-MANIFEST-v0.2 em '{}': {err}",
            schema_path.display()
        )
    })
}

fn load_ucf_manifest_schema() -> Value {
    let raw = load_ucf_manifest_schema_raw();
    parse_strict_json_object(raw.as_bytes(), false)
        .expect("schema normativo AOS-UCF-ADAPTER-MANIFEST-v0.2 deve ser JSON estrito válido")
}

// ============================================================================
// Estágio S0 — Parser JSON Estrito (AOS-UCF-ADAPTER-MANIFEST-SCHEMA-v0.2 §2)
// ============================================================================

struct StrictJsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    enforce_manifest_number_domain: bool,
}

impl<'a> StrictJsonScanner<'a> {
    fn new(bytes: &'a [u8], enforce_manifest_number_domain: bool) -> Self {
        Self {
            bytes,
            pos: 0,
            enforce_manifest_number_domain,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root_object(&mut self) -> Result<(), String> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err("S0: raiz do documento JSON deve ser um objeto".to_string());
        }
        self.parse_object("$")?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!(
                "S0: bytes residuais após objeto raiz na posição {}",
                self.pos
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self, path: &str) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(path),
            Some(b'[') => self.parse_array(path),
            Some(b'"') => {
                let s = self.parse_string(path)?;
                validate_nfc(&s, path)
                    .map_err(|err| format!("S0: string fora de NFC em {path}: {err}"))
            }
            Some(b't') => self.expect_literal(b"true", path),
            Some(b'f') => self.expect_literal(b"false", path),
            Some(b'n') => self.expect_literal(b"null", path),
            Some(b'-' | b'0'..=b'9') => self.parse_number(path),
            Some(other) => Err(format!(
                "S0: token inválido '{}' (0x{other:02x}) em {path}",
                other as char
            )),
            None => Err(format!("S0: fim inesperado de entrada em {path}")),
        }
    }

    fn parse_object(&mut self, path: &str) -> Result<(), String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut seen_keys = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("S0: chave de objeto esperada em {path}"));
            }
            let key = self.parse_string(path)?;
            validate_nfc(&key, path)
                .map_err(|err| format!("S0: chave fora de NFC em {path}: {err}"))?;
            if !seen_keys.insert(key.clone()) {
                return Err(format!("S0: chave duplicada '{key}' em {path}"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("S0: ':' esperado após chave '{key}' em {path}"));
            }
            self.pos += 1;
            let child_path = format!("{path}.{key}");
            self.parse_value(&child_path)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(format!("S0: ',' ou '}}' esperado em {path}"));
                }
            }
        }
    }

    fn parse_array(&mut self, path: &str) -> Result<(), String> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        let mut idx = 0usize;
        loop {
            self.parse_value(&format!("{path}[{idx}]"))?;
            idx += 1;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(format!("S0: ',' ou ']' esperado em {path}"));
                }
            }
        }
    }

    fn parse_string(&mut self, path: &str) -> Result<String, String> {
        let start = self.pos;
        self.pos += 1; // '"'
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    self.pos += 1;
                    let raw = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|err| format!("S0: UTF-8 inválido em {path}: {err}"))?;
                    return serde_json::from_str::<String>(raw)
                        .map_err(|err| format!("S0: string JSON inválida em {path}: {err}"));
                }
                b'\\' => {
                    self.pos += 2;
                }
                b if b < 0x20 => {
                    return Err(format!(
                        "S0: caractere de controle não escapado 0x{b:02x} em {path}"
                    ));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(format!("S0: string não terminada em {path}"))
    }

    fn parse_number(&mut self, path: &str) -> Result<(), String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let token = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| format!("S0: UTF-8 inválido em número ({path}): {err}"))?;

        if !self.enforce_manifest_number_domain {
            serde_json::from_str::<serde_json::Number>(token)
                .map_err(|err| format!("S0: número JSON inválido '{token}' em {path}: {err}"))?;
            return Ok(());
        }

        if token == "-0" {
            return Err(format!("S0 (STR-021): '-0' proibido em {path}"));
        }
        if token.starts_with('-') {
            return Err(format!(
                "S0 (STR-018): número negativo '{token}' proibido em {path}"
            ));
        }
        if token.contains('.') {
            return Err(format!(
                "S0 (STR-019): número decimal '{token}' proibido em {path}"
            ));
        }
        if token.contains('e') || token.contains('E') {
            return Err(format!(
                "S0 (STR-020): notação exponencial '{token}' proibida em {path}"
            ));
        }
        if token.len() > 1 && token.starts_with('0') {
            return Err(format!(
                "S0: zero à esquerda proibido em '{token}' ({path})"
            ));
        }
        let parsed = token.parse::<u64>().map_err(|_| {
            format!("S0 (STR-017): inteiro fora do domínio seguro '{token}' em {path}")
        })?;
        if parsed > MAX_SAFE_INTEGER {
            return Err(format!(
                "S0 (STR-017): inteiro {parsed} excede o máximo seguro {MAX_SAFE_INTEGER} em {path}"
            ));
        }
        Ok(())
    }

    fn expect_literal(&mut self, literal: &[u8], path: &str) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(format!("S0: literal inválido em {path}"))
        }
    }
}

/// Estágio S0: valida UTF-8 estrito, ausência de BOM, ausência de chaves
/// duplicadas, Unicode NFC, raiz objeto e domínio numérico estrito.
fn parse_strict_json_object(
    raw_bytes: &[u8],
    enforce_manifest_number_domain: bool,
) -> Result<Value, String> {
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("S0: BOM UTF-8 rejeitado".to_string());
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|err| format!("S0: sequência UTF-8 inválida: {err}"))?;
    let mut scanner = StrictJsonScanner::new(text.as_bytes(), enforce_manifest_number_domain);
    scanner.parse_root_object()?;
    serde_json::from_str(text).map_err(|err| format!("S0: falha no parse JSON: {err}"))
}

// ============================================================================
// Estágio S2 — Validadores de Padrões e Formatos Estritos (`format-assertion`)
// ============================================================================

fn is_valid_identifier(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    bytes[0].is_ascii_uppercase()
        && bytes[1..].iter().all(|b| {
            b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b':' | b'-')
        })
}

fn is_valid_semver(s: &str) -> bool {
    let (core_and_pre, build) = match s.split_once('+') {
        Some((left, right)) => {
            if right.is_empty()
                || !right
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return false;
            }
            (left, Some(right))
        }
        None => (s, None),
    };
    let _ = build;
    let (core, pre) = match core_and_pre.split_once('-') {
        Some((left, right)) => {
            if right.is_empty()
                || !right
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return false;
            }
            (left, Some(right))
        }
        None => (core_and_pre, None),
    };
    let _ = pre;
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    })
}

fn is_valid_digest256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_reverse_namespace(s: &str) -> bool {
    let segments: Vec<&str> = s.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|seg| {
        let bytes = seg.as_bytes();
        !bytes.is_empty()
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    })
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Valida `format: "date-time"` como asserção estrita RFC 3339 UTC com sufixo `Z`
/// e verificação real de calendário (incluindo anos bissextos).
fn is_valid_rfc3339_utc_timestamp(s: &str) -> bool {
    let Some(without_z) = s.strip_suffix('Z') else {
        return false;
    };
    let Some((date_part, time_part)) = without_z.split_once('T') else {
        return false;
    };
    let date_bytes = date_part.as_bytes();
    if date_bytes.len() != 10 || date_bytes[4] != b'-' || date_bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = date_part[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = date_part[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = date_part[8..10].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    if day < 1 || day > max_day {
        return false;
    }

    let (hms, frac) = match time_part.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time_part, None),
    };
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let hms_bytes = hms.as_bytes();
    if hms_bytes.len() != 8 || hms_bytes[2] != b':' || hms_bytes[5] != b':' {
        return false;
    }
    let Ok(hour) = hms[0..2].parse::<u32>() else {
        return false;
    };
    let Ok(minute) = hms[3..5].parse::<u32>() else {
        return false;
    };
    let Ok(second) = hms[6..8].parse::<u32>() else {
        return false;
    };
    hour <= 23 && minute <= 59 && second <= 60
}

/// Valida `format: "uri"` como asserção estrita de URI absoluta RFC 3986.
fn is_valid_absolute_uri(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    let scheme_bytes = scheme.as_bytes();
    if scheme_bytes.is_empty()
        || !scheme_bytes[0].is_ascii_alphabetic()
        || !scheme_bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    if rest.is_empty() {
        return false;
    }
    // Rejeita espaços, caracteres de controle e delimitadores proibidos em RFC 3986
    let rest_bytes = rest.as_bytes();
    for (i, &b) in rest_bytes.iter().enumerate() {
        if b <= 0x20
            || b == 0x7F
            || matches!(
                b,
                b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
            )
        {
            return false;
        }
        if b == b'%'
            && (i + 2 >= rest_bytes.len()
                || !rest_bytes[i + 1].is_ascii_hexdigit()
                || !rest_bytes[i + 2].is_ascii_hexdigit())
        {
            return false;
        }
    }
    // Se usa autoridade (`//...`), o host não pode ser vazio
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let authority = after_slashes
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.is_empty() {
            return false;
        }
    }
    true
}

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r"^[A-Z][A-Z0-9._:-]*$" => Ok(is_valid_identifier(value)),
        r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$" => {
            Ok(is_valid_semver(value))
        }
        r"^[0-9a-f]{64}$" => Ok(is_valid_digest256(value)),
        r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$" => {
            Ok(is_valid_rfc3339_utc_timestamp(value))
        }
        r#"^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`]+$"# => Ok(is_valid_absolute_uri(value)),
        r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$" => Ok(is_valid_reverse_namespace(value)),
        other => Err(format!(
            "padrão regex não suportado pelo validador fail-closed: '{other}'"
        )),
    }
}

fn validate_strict_format(format: &str, value: &str, path: &str) -> Result<(), String> {
    match format {
        "uri" => {
            if is_valid_absolute_uri(value) {
                Ok(())
            } else {
                Err(format!(
                    "{path}: falha na asserção format='uri' para '{value}'"
                ))
            }
        }
        "date-time" => {
            if is_valid_rfc3339_utc_timestamp(value) {
                Ok(())
            } else {
                Err(format!(
                    "{path}: falha na asserção format='date-time' (UTC Z) para '{value}'"
                ))
            }
        }
        other => Err(format!(
            "{path}: format '{other}' não suportado pelo validador fail-closed"
        )),
    }
}

fn resolve_local_ref<'a>(root_schema: &'a Value, reference: &str) -> Result<&'a Value, String> {
    let Some(def_name) = reference.strip_prefix("#/$defs/") else {
        return Err(format!(
            "referência '$ref' externa ou fora de '#/$defs/': '{reference}'"
        ));
    };
    root_schema
        .get("$defs")
        .and_then(Value::as_object)
        .and_then(|defs| defs.get(def_name))
        .ok_or_else(|| format!("definição '$defs/{def_name}' inexistente para '{reference}'"))
}

/// Valida uma instância contra um nó JSON Schema Draft 2020-12 com resolução
/// de `$ref` e asserção estrita de `format`.
fn validate_against_schema_node(
    root_schema: &Value,
    node: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    let schema_obj = node
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser um objeto JSON"))?;

    if let Some(reference) = schema_obj.get("$ref").and_then(Value::as_str) {
        let target = resolve_local_ref(root_schema, reference)?;
        validate_against_schema_node(root_schema, target, instance, path)?;
    }

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut errors = Vec::new();
        for branch in one_of {
            match validate_against_schema_node(root_schema, branch, instance, path) {
                Ok(()) => matches += 1,
                Err(err) => errors.push(err),
            }
        }
        if matches != 1 {
            return Err(format!(
                "{path}: valor não satisfaz exatamente uma alternativa em oneOf (correspondências={matches}; erros={errors:?})"
            ));
        }
    }

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_ok = match expected_type {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            "boolean" => instance.is_boolean(),
            "null" => instance.is_null(),
            other => {
                return Err(format!(
                    "{path}: tipo JSON Schema não suportado '{other}' (fail-closed)"
                ))
            }
        };
        if !type_ok {
            return Err(format!(
                "{path}: tipo inválido — esperado '{expected_type}', recebido {instance}"
            ));
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if instance != expected_const {
            return Err(format!(
                "{path}: valor deve ser exatamente {expected_const}, recebido {instance}"
            ));
        }
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_values.iter().any(|allowed| allowed == instance) {
            return Err(format!(
                "{path}: valor {instance} fora do conjunto enum permitido"
            ));
        }
    }

    if let Some(s) = instance.as_str() {
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (s.chars().count() as u64) < min_len {
                return Err(format!(
                    "{path}: string com comprimento menor que minLength={min_len}"
                ));
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if (s.chars().count() as u64) > max_len {
                return Err(format!("{path}: string excede maxLength={max_len}"));
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(Value::as_str) {
            if !matches_supported_pattern(pattern, s)? {
                return Err(format!(
                    "{path}: string '{s}' não corresponde ao padrão '{pattern}'"
                ));
            }
        }
        if let Some(format) = schema_obj.get("format").and_then(Value::as_str) {
            validate_strict_format(format, s, path)?;
        }
    }

    if let Some(num) = instance.as_i64() {
        if let Some(min_val) = schema_obj.get("minimum").and_then(Value::as_i64) {
            if num < min_val {
                return Err(format!("{path}: inteiro {num} menor que minimum={min_val}"));
            }
        }
        if let Some(max_val) = schema_obj.get("maximum").and_then(Value::as_i64) {
            if num > max_val {
                return Err(format!("{path}: inteiro {num} maior que maximum={max_val}"));
            }
        }
    } else if let Some(num) = instance.as_u64() {
        if let Some(min_val) = schema_obj.get("minimum").and_then(Value::as_u64) {
            if num < min_val {
                return Err(format!("{path}: inteiro {num} menor que minimum={min_val}"));
            }
        }
        if let Some(max_val) = schema_obj.get("maximum").and_then(Value::as_u64) {
            if num > max_val {
                return Err(format!("{path}: inteiro {num} maior que maximum={max_val}"));
            }
        }
    }

    if let Some(arr) = instance.as_array() {
        if schema_obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            let mut seen = Vec::with_capacity(arr.len());
            for item in arr {
                if seen.contains(&item) {
                    return Err(format!("{path}: array contém item duplicado {item}"));
                }
                seen.push(item);
            }
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_against_schema_node(
                    root_schema,
                    item_schema,
                    item,
                    &format!("{path}[{idx}]"),
                )?;
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                let field = req
                    .as_str()
                    .ok_or_else(|| format!("{path}: entrada inválida em required"))?;
                if !obj.contains_key(field) {
                    return Err(format!("{path}: campo obrigatório ausente '{field}'"));
                }
            }
        }

        if let Some(prop_names_schema) = schema_obj.get("propertyNames") {
            for key in obj.keys() {
                validate_against_schema_node(
                    root_schema,
                    prop_names_schema,
                    &Value::String(key.clone()),
                    &format!("{path}.<key:{key}>"),
                )?;
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        let additional = schema_obj.get("additionalProperties");

        for (key, val) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                validate_against_schema_node(
                    root_schema,
                    prop_schema,
                    val,
                    &format!("{path}.{key}"),
                )?;
            } else if let Some(add_schema) = additional {
                if add_schema.as_bool() == Some(false) {
                    return Err(format!(
                        "{path}: campo desconhecido '{key}' rejeitado por additionalProperties: false"
                    ));
                } else if add_schema.is_object() {
                    validate_against_schema_node(
                        root_schema,
                        add_schema,
                        val,
                        &format!("{path}.{key}"),
                    )?;
                }
            }
        }
    }

    Ok(())
}

fn collect_refs(node: &Value, refs: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            if let Some(r) = map.get("$ref").and_then(Value::as_str) {
                refs.push(r.to_string());
            }
            for val in map.values() {
                collect_refs(val, refs);
            }
        }
        Value::Array(arr) => {
            for val in arr {
                collect_refs(val, refs);
            }
        }
        _ => {}
    }
}

fn collect_supported_schema_keywords_and_patterns(node: &Value) -> Result<(), String> {
    if let Value::Object(map) = node {
        if let Some(pattern) = map.get("pattern").and_then(Value::as_str) {
            let _ = matches_supported_pattern(pattern, "")?;
        }
        if let Some(format) = map.get("format").and_then(Value::as_str) {
            if !matches!(format, "uri" | "date-time") {
                return Err(format!("format não suportado no schema: '{format}'"));
            }
        }
        for (k, v) in map {
            if k != "x-aos-contract" {
                collect_supported_schema_keywords_and_patterns(v)?;
            }
        }
    } else if let Value::Array(arr) = node {
        for v in arr {
            collect_supported_schema_keywords_and_patterns(v)?;
        }
    }
    Ok(())
}

fn has_ref_cycle(
    def_name: &str,
    graph: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) -> bool {
    if visited.contains(def_name) {
        return false;
    }
    if !visiting.insert(def_name.to_string()) {
        return true;
    }
    if let Some(neighbors) = graph.get(def_name) {
        for next in neighbors {
            if has_ref_cycle(next, graph, visiting, visited) {
                return true;
            }
        }
    }
    visiting.remove(def_name);
    visited.insert(def_name.to_string());
    false
}

/// Constrói um manifesto sintético em memória (não é fixture de produção;
/// `FIXTURE_GENERATION_NOT_AUTHORIZED` permanece mantido) para exercitar `STR-001..028`.
fn minimal_valid_manifest_in_memory() -> Value {
    json!({
        "manifest_id": "AOS.UCF.ADAPTER:TEST-01",
        "manifest_version": "0.2.0",
        "contract_version": "0.1.0",
        "adapter_identity": {
            "adapter_id": "ADAPTER.HTTP:CORE-01",
            "adapter_version": "1.0.0",
            "implementation_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "publisher_id": "PUBLISHER:ARKHE-OS",
            "signing_key_id": "KEY:ED25519-01",
            "signature_profile": "ED25519",
            "source_repository": "https://arkhe.computer/repos/arkhe-os",
            "build_provenance": "https://arkhe.computer/provenance/build-001",
            "supported_platforms": ["linux-x86_64"],
            "lifecycle_state": "DECLARED"
        },
        "protocol_bindings": [
            {
                "protocol_binding_id": "PROTO:HTTPS-01",
                "protocol_family": "HTTP",
                "protocol_version": "1.1",
                "conformance_ref": "https://www.rfc-editor.org/rfc/rfc9110",
                "implementation_name": "arkhe-http-adapter",
                "implementation_version": "1.0.0"
            }
        ],
        "transport_bindings": [
            {
                "transport_binding_id": "TRANS:TLS13-01",
                "transport_name": "TLS",
                "transport_version": "1.3",
                "security_profile": "SEC:TLS13-STRICT"
            }
        ],
        "endpoint_profiles": [
            {
                "endpoint_profile_id": "EP:API-01",
                "protocol_binding_ids": ["PROTO:HTTPS-01"],
                "transport_binding_ids": ["TRANS:TLS13-01"],
                "endpoint_kind": "CLIENT",
                "exposure": "PRIVATE_NETWORK",
                "endpoint_template": "https://api.internal.arkhe.computer/v1/{resource}"
            }
        ],
        "operation_catalog": [
            {
                "operation_id": "OP:READ-STATUS",
                "operation_version": "1.0.0",
                "operation_name": "read_status",
                "operation_type": "READ",
                "resource_ids": ["RES:STATUS-01"],
                "endpoint_profile_ids": ["EP:API-01"],
                "input_schema_ref": "https://arkhe.computer/schemas/ucf/op-read-in.json",
                "output_schema_ref": "https://arkhe.computer/schemas/ucf/op-read-out.json",
                "side_effects": [],
                "preconditions": ["endpoint_reachable"],
                "postconditions": ["status_returned"],
                "timeout_ms": 5000,
                "idempotency_mode": "REMOTE_IDEMPOTENT",
                "reversibility": "REVERSIBLE",
                "risk_profile_id": "RISK:LOW-READ",
                "capability_profile_id": "CAP:READ-01",
                "evidence_profile_id": "EV:BASIC-01"
            }
        ],
        "resource_catalog": [
            {
                "resource_id": "RES:STATUS-01",
                "resource_type": "service_status",
                "resource_class": "PRIVATE_DATA",
                "namespace": "arkhe.internal",
                "owner_identity": "OWNER:ARKHE-OPS",
                "endpoint_profile_ids": ["EP:API-01"],
                "sensitivity": "INTERNAL",
                "criticality": "LOW",
                "allowed_operations": ["OP:READ-STATUS"],
                "resource_constraints": ["read_only"],
                "provenance": "https://arkhe.computer/resources/status-01"
            }
        ],
        "risk_profiles": [
            {
                "risk_profile_id": "RISK:LOW-READ",
                "operation_type": "READ",
                "resource_class": "PRIVATE_DATA",
                "exposure": "PRIVATE_NETWORK",
                "impact": "LIMITED",
                "reversibility": "REVERSIBLE",
                "authority_required": "READ_CAPABILITY",
                "evidence_requirement": ["TRANSPORT", "IDENTITY"]
            }
        ],
        "identity_profiles": [
            {
                "identity_profile_id": "ID:WORKLOAD-01",
                "namespace": "arkhe.workload",
                "authentication_method": "mTLS",
                "verification_method": "X509_CHAIN",
                "identity_state": "AUTHENTICATED",
                "revocation_source": "https://arkhe.computer/revocation/crl",
                "evidence_refs": [
                    "https://arkhe.computer/evidence/id-01",
                    "urn:arkhe:evidence:identity:02"
                ]
            }
        ],
        "capability_requirements": [
            {
                "capability_profile_id": "CAP:READ-01",
                "required_actions": ["ACT:READ"],
                "resource_scope": ["RES:STATUS-01"],
                "subject_constraints": ["same_tenant"],
                "audience": "AUD:ARKHE-ADAPTER",
                "delegation_allowed": false,
                "max_delegation_depth": 0,
                "usage_constraints": ["no_offline_cache"],
                "max_lifetime_seconds": 300,
                "approval_requirements": [],
                "revocation_domain": "REV:ARKHE-LOCAL"
            }
        ],
        "evidence_profiles": [
            {
                "evidence_profile_id": "EV:BASIC-01",
                "required_evidence_types": ["TRANSPORT", "IDENTITY"],
                "independent_verification_required": false,
                "retention_seconds": 86400,
                "evidence_source_constraints": ["signed_receipt"]
            }
        ],
        "resource_limits": {
            "quota_scope": "ADAPTER",
            "max_connections": 16,
            "max_sessions": 32,
            "max_requests": 1000,
            "max_bytes": 1048576,
            "max_memory_bytes": 67108864,
            "max_cpu_millis": 1000,
            "max_pending_operations": 64,
            "max_execution_seconds": 30
        },
        "recovery_profile": {
            "timeout_outcome": "UNCONFIRMED",
            "acknowledgement_is_terminal": false,
            "blind_retry_allowed": false,
            "unknown_outcome": "UNCONFIRMED",
            "reconciliation_required": true,
            "status_query_operation_id": "OP:READ-STATUS",
            "compensation_operation_ids": []
        },
        "conformance_profile": {
            "required_test_profile_ids": ["TEST:S0-S2"],
            "required_evidence_types": ["TRANSPORT", "IDENTITY"],
            "homologation_scope": ["SCOPE:STRUCTURAL"]
        },
        "declared_constraints": [
            {
                "constraint_id": "CONST:NO-BLIND-RETRY",
                "description": "Retry cego é proibido após timeout.",
                "mandatory": true
            }
        ],
        "extensions": {
            "computer.arkhe.ucf": {
                "extension_version": "0.1.0",
                "schema_digest": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "data": {}
            }
        }
    })
}

// ============================================================================
// Estágio S1 — Meta-Validação (`META-001..012`), `$id`, `C14N-B02` e `format-assertion`
// ============================================================================

#[test]
fn meta_schema_draft_2020_12_and_strict_format_assertions() {
    let raw = load_ucf_manifest_schema_raw();

    // META-003: sintaxe JSON estrita do schema (sem BOM, sem chaves duplicadas, NFC)
    let schema = parse_strict_json_object(raw.as_bytes(), false)
        .expect("META-003: schema deve ser JSON estrito válido");

    // META-001: $schema Draft 2020-12 e $id canônico (sem placeholder arkhe.example)
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "META-001: $schema deve declarar JSON Schema Draft 2020-12"
    );
    let schema_id = schema
        .get("$id")
        .and_then(Value::as_str)
        .expect("schema deve declarar $id canônico");
    assert_eq!(
        schema_id, EXPECTED_SCHEMA_ID,
        "$id deve usar domínio canônico arkhe.computer e não o placeholder arkhe.example"
    );
    assert!(
        !raw.contains("arkhe.example"),
        "placeholder 'arkhe.example' não pode permanecer no schema v0.2 materializado"
    );

    // META-004: compilação no validador Draft 2020-12 fail-closed
    collect_supported_schema_keywords_and_patterns(&schema)
        .expect("META-004: todas as palavras-chave, padrões e formatos do schema devem compilar");

    // META-002 & META-011: exatamente 25 $defs e 85 $refs internos resolvidos
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .expect("schema deve declarar $defs");
    assert_eq!(
        defs.len(),
        25,
        "META-011: schema v0.2 deve preservar exatamente 25 definições em $defs"
    );
    let mut all_refs = Vec::new();
    collect_refs(&schema, &mut all_refs);
    assert_eq!(
        all_refs.len(),
        85,
        "META-002: schema v0.2 deve conter exatamente 85 referências $ref internas"
    );
    for reference in &all_refs {
        resolve_local_ref(&schema, reference).unwrap_or_else(|err| {
            panic!("META-002/META-011: falha ao resolver '{reference}': {err}")
        });
    }

    // META-012: nenhuma dependência circular não prevista em $defs
    let mut ref_graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (def_name, def_val) in defs {
        let mut def_refs = Vec::new();
        collect_refs(def_val, &mut def_refs);
        let targets = def_refs
            .into_iter()
            .filter_map(|r| r.strip_prefix("#/$defs/").map(ToString::to_string))
            .collect();
        ref_graph.insert(def_name.clone(), targets);
    }
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for def_name in defs.keys() {
        assert!(
            !has_ref_cycle(def_name, &ref_graph, &mut visiting, &mut visited),
            "META-012: ciclo de referência $ref detectado a partir de '$defs/{def_name}'"
        );
    }

    // META-005: raiz e todos os 15 objetos normativos em $defs fechados
    assert_eq!(
        schema.get("additionalProperties").and_then(Value::as_bool),
        Some(false),
        "META-005: objeto raiz deve declarar additionalProperties: false"
    );
    for def_name in CLOSED_OBJECT_DEFS {
        assert_eq!(
            defs.get(def_name)
                .and_then(|d| d.get("additionalProperties"))
                .and_then(Value::as_bool),
            Some(false),
            "META-005: '$defs/{def_name}' deve declarar additionalProperties: false"
        );
    }

    // META-006: signatureProfile com exatamente 3 valores normativos
    let sig_enum: Vec<&str> = defs
        .get("signatureProfile")
        .and_then(|d| d.get("enum"))
        .and_then(Value::as_array)
        .expect("META-006: signatureProfile deve declarar enum")
        .iter()
        .map(|v| {
            v.as_str()
                .expect("enum de signatureProfile deve conter strings")
        })
        .collect();
    assert_eq!(
        sig_enum,
        vec!["ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65"],
        "META-006: signatureProfile deve conter exatamente os 3 perfis criptográficos normativos"
    );

    // META-007: safeInteger e positiveInteger limitados a 9007199254740991
    assert_eq!(
        defs.get("safeInteger")
            .and_then(|d| d.get("minimum"))
            .and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        defs.get("safeInteger")
            .and_then(|d| d.get("maximum"))
            .and_then(Value::as_u64),
        Some(MAX_SAFE_INTEGER),
        "META-007: safeInteger.maximum deve ser 9007199254740991"
    );
    assert_eq!(
        defs.get("positiveInteger")
            .and_then(|d| d.get("minimum"))
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        defs.get("positiveInteger")
            .and_then(|d| d.get("maximum"))
            .and_then(Value::as_u64),
        Some(MAX_SAFE_INTEGER),
        "META-007: positiveInteger.maximum deve ser 9007199254740991"
    );

    // META-008: exigência de format-assertion em x-aos-contract e asserção ativa em uri/timestamp
    assert_eq!(
        schema
            .pointer("/x-aos-contract/format_assertion_required")
            .and_then(Value::as_bool),
        Some(true),
        "META-008: x-aos-contract.format_assertion_required deve ser true"
    );
    let required_vocabs: Vec<&str> = schema
        .pointer("/x-aos-contract/required_vocabularies")
        .and_then(Value::as_array)
        .expect("META-008: required_vocabularies deve estar declarado")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        required_vocabs.contains(&FORMAT_ASSERTION_VOCAB),
        "META-008: vocabulário '{FORMAT_ASSERTION_VOCAB}' deve constar em required_vocabularies"
    );
    let uri_def = defs.get("uri").expect("$defs/uri deve existir");
    assert_eq!(uri_def.get("format").and_then(Value::as_str), Some("uri"));
    assert!(
        uri_def.get("pattern").and_then(Value::as_str).is_some(),
        "META-008: $defs/uri deve declarar padrão lexical absoluto em adição a format=uri"
    );
    let ts_def = defs.get("timestamp").expect("$defs/timestamp deve existir");
    assert_eq!(
        ts_def.get("format").and_then(Value::as_str),
        Some("date-time")
    );
    assert!(
        validate_against_schema_node(&schema, uri_def, &json!("/relative/path"), "$.uri").is_err(),
        "META-008: format=uri com asserção ativa deve rejeitar URI relativa"
    );
    assert!(
        validate_against_schema_node(&schema, ts_def, &json!("2026-02-30T12:00:00Z"), "$.ts")
            .is_err(),
        "META-008: format=date-time com asserção ativa deve rejeitar data impossível"
    );

    // META-009: contract_version constante "0.1.0"
    assert_eq!(
        schema
            .pointer("/properties/contract_version/const")
            .and_then(Value::as_str),
        Some("0.1.0"),
        "META-009: contract_version deve ser constante '0.1.0'"
    );

    // META-010: todas as 18 propriedades obrigatórias da raiz presentes em required e properties
    let root_required: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .expect("META-010: raiz deve declarar required")
        .iter()
        .map(|v| v.as_str().expect("required deve conter strings"))
        .collect();
    let root_props = schema
        .get("properties")
        .and_then(Value::as_object)
        .expect("META-010: raiz deve declarar properties");
    for field in ROOT_REQUIRED_FIELDS {
        assert!(
            root_required.contains(field),
            "META-010: campo obrigatório '{field}' ausente em root.required"
        );
        assert!(
            root_props.contains_key(field),
            "META-010: campo obrigatório '{field}' ausente em root.properties"
        );
    }
    for def_name in CLOSED_OBJECT_DEFS {
        let def_obj = defs.get(def_name).unwrap().as_object().unwrap();
        let reqs = def_obj
            .get("required")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("META-010: '$defs/{def_name}' deve declarar required"));
        let props = def_obj
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("META-010: '$defs/{def_name}' deve declarar properties"));
        for req in reqs {
            let field = req.as_str().unwrap();
            assert!(
                props.contains_key(field),
                "META-010: campo obrigatório '{field}' em '$defs/{def_name}' ausente em properties"
            );
        }
    }

    // Correção C14N-B02: identityProfile.evidence_refs explicitamente classificado como SET
    let evidence_refs = schema
        .pointer("/$defs/identityProfile/properties/evidence_refs")
        .expect("C14N-B02: identityProfile.evidence_refs deve existir");
    assert_eq!(
        evidence_refs
            .get("x-aos-array-semantics")
            .and_then(Value::as_str),
        Some("SET"),
        "C14N-B02: identityProfile.evidence_refs deve ser classificado como SET"
    );
    assert_eq!(
        evidence_refs.get("uniqueItems").and_then(Value::as_bool),
        Some(true),
        "C14N-B02: identityProfile.evidence_refs deve exigir uniqueItems: true"
    );

    // Fronteira epistêmica: S3–S9 adiados (VALIDATION_NOT_EXECUTED) e fixtures não autorizadas
    assert_eq!(
        schema
            .pointer("/x-aos-contract/deferred_stages_status")
            .and_then(Value::as_str),
        Some("VALIDATION_NOT_EXECUTED"),
        "S3–S9 devem permanecer explicitamente em VALIDATION_NOT_EXECUTED"
    );
    let gates: Vec<&str> = schema
        .pointer("/x-aos-contract/governance_gates")
        .and_then(Value::as_array)
        .expect("governance_gates deve estar declarado")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        gates.contains(&"FIXTURE_GENERATION_NOT_AUTHORIZED"),
        "gate FIXTURE_GENERATION_NOT_AUTHORIZED deve permanecer ativo"
    );
    assert!(
        gates.contains(&"IMPLEMENTATION_NOT_AUTHORIZED"),
        "gate IMPLEMENTATION_NOT_AUTHORIZED deve permanecer ativo"
    );
    assert!(
        gates.contains(&"FREEZE_NOT_AUTHORIZED"),
        "gate FREEZE_NOT_AUTHORIZED deve permanecer ativo"
    );
}

// ============================================================================
// Estágio S2 — Testes Estruturais: Campos e Objetos (`STR-001..010`)
// ============================================================================

#[test]
fn s2_structural_fields_and_objects_str_001_to_str_010() {
    let schema = load_ucf_manifest_schema();

    // STR-001: manifesto com todos os campos obrigatórios aceito estruturalmente
    let base = minimal_valid_manifest_in_memory();
    validate_against_schema_node(&schema, &schema, &base, "$")
        .expect("STR-001: manifesto completo deve ser aceito estruturalmente");

    // STR-002: omissão de manifest_id rejeitada
    let mut str_002 = base.clone();
    str_002.as_object_mut().unwrap().remove("manifest_id");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_002, "$").is_err(),
        "STR-002: omissão de manifest_id deve ser rejeitada"
    );

    // STR-003: omissão de adapter_identity rejeitada
    let mut str_003 = base.clone();
    str_003.as_object_mut().unwrap().remove("adapter_identity");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_003, "$").is_err(),
        "STR-003: omissão de adapter_identity deve ser rejeitada"
    );

    // STR-004: campo adicional no objeto raiz rejeitado
    let mut str_004 = base.clone();
    str_004["unexpected_root_field"] = json!(true);
    assert!(
        validate_against_schema_node(&schema, &schema, &str_004, "$").is_err(),
        "STR-004: campo adicional na raiz deve ser rejeitado"
    );

    // STR-005: campo adicional em operation_catalog rejeitado
    let mut str_005 = base.clone();
    str_005["operation_catalog"][0]["extra_op_field"] = json!("forged");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_005, "$").is_err(),
        "STR-005: campo adicional em operation_catalog deve ser rejeitado"
    );

    // STR-006: campo adicional em resource_catalog rejeitado
    let mut str_006 = base.clone();
    str_006["resource_catalog"][0]["extra_res_field"] = json!("forged");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_006, "$").is_err(),
        "STR-006: campo adicional em resource_catalog deve ser rejeitado"
    );

    // STR-007: campo adicional em adapter_identity rejeitado
    let mut str_007 = base.clone();
    str_007["adapter_identity"]["extra_id_field"] = json!("forged");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_007, "$").is_err(),
        "STR-007: campo adicional em adapter_identity deve ser rejeitado"
    );

    // STR-008: campo adicional dentro de extensionEnvelope rejeitado
    let mut str_008 = base.clone();
    str_008["extensions"]["computer.arkhe.ucf"]["extra_env_field"] = json!("forged");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_008, "$").is_err(),
        "STR-008: campo adicional em extensionEnvelope deve ser rejeitado"
    );

    // STR-009: tipo incorreto em campo obrigatório rejeitado
    let mut str_009 = base.clone();
    str_009["manifest_id"] = json!(12345);
    assert!(
        validate_against_schema_node(&schema, &schema, &str_009, "$").is_err(),
        "STR-009: tipo incorreto em campo obrigatório deve ser rejeitado"
    );

    // STR-010: contract_version diferente de 0.1.0 rejeitado
    let mut str_010 = base;
    str_010["contract_version"] = json!("0.2.0");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_010, "$").is_err(),
        "STR-010: contract_version diferente de '0.1.0' deve ser rejeitado"
    );
}

// ============================================================================
// Estágios S0 & S2 — Identificadores e Domínio Numérico (`STR-011..022`)
// ============================================================================

#[test]
fn s0_s2_identifiers_and_numbers_str_011_to_str_022() {
    let schema = load_ucf_manifest_schema();
    let base = minimal_valid_manifest_in_memory();

    // STR-011: identificador no padrão permitido aceito
    let mut str_011 = base.clone();
    str_011["manifest_id"] = json!("AOS_UCF.ADAPTER:V0-9");
    validate_against_schema_node(&schema, &schema, &str_011, "$")
        .expect("STR-011: identificador válido deve ser aceito");

    // STR-012: identificador vazio rejeitado
    let mut str_012 = base.clone();
    str_012["manifest_id"] = json!("");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_012, "$").is_err(),
        "STR-012: identificador vazio deve ser rejeitado"
    );

    // STR-013: identificador com espaço rejeitado
    let mut str_013 = base.clone();
    str_013["manifest_id"] = json!("AOS INVALID ID");
    assert!(
        validate_against_schema_node(&schema, &schema, &str_013, "$").is_err(),
        "STR-013: identificador com espaço deve ser rejeitado"
    );

    // STR-014: identificador acima de 128 caracteres rejeitado
    let mut str_014 = base.clone();
    str_014["manifest_id"] = json!(format!("A{}", "B".repeat(128)));
    assert!(
        validate_against_schema_node(&schema, &schema, &str_014, "$").is_err(),
        "STR-014: identificador com 129 caracteres deve ser rejeitado"
    );

    // STR-015: inteiro zero em safeInteger aceito (e rejeitado em positiveInteger)
    let mut str_015 = base.clone();
    str_015["resource_limits"]["max_connections"] = json!(0);
    validate_against_schema_node(&schema, &schema, &str_015, "$")
        .expect("STR-015: zero em safeInteger deve ser aceito");
    str_015["operation_catalog"][0]["timeout_ms"] = json!(0);
    assert!(
        validate_against_schema_node(&schema, &schema, &str_015, "$").is_err(),
        "STR-015: zero em positiveInteger deve ser rejeitado"
    );

    // STR-016: inteiro máximo permitido (9007199254740991) aceito
    let mut str_016 = base.clone();
    str_016["resource_limits"]["max_bytes"] = json!(MAX_SAFE_INTEGER);
    validate_against_schema_node(&schema, &schema, &str_016, "$")
        .expect("STR-016: inteiro máximo seguro 9007199254740991 deve ser aceito");

    // STR-017: inteiro acima do máximo rejeitado (tanto em S0 quanto em S2)
    let mut str_017 = base.clone();
    str_017["resource_limits"]["max_bytes"] = json!(MAX_SAFE_INTEGER + 1);
    assert!(
        validate_against_schema_node(&schema, &schema, &str_017, "$").is_err(),
        "STR-017: inteiro acima de 9007199254740991 deve ser rejeitado em S2"
    );
    assert!(
        parse_strict_json_object(br#"{"max_bytes":9007199254740992}"#, true).is_err(),
        "STR-017: inteiro acima de 9007199254740991 deve ser rejeitado em S0"
    );

    // STR-018: inteiro negativo rejeitado (S0 e S2)
    let mut str_018 = base;
    str_018["resource_limits"]["max_connections"] = json!(-1);
    assert!(
        validate_against_schema_node(&schema, &schema, &str_018, "$").is_err(),
        "STR-018: inteiro negativo deve ser rejeitado em S2"
    );
    assert!(
        parse_strict_json_object(br#"{"max_connections":-1}"#, true).is_err(),
        "STR-018: inteiro negativo deve ser rejeitado em S0"
    );

    // STR-019: número decimal rejeitado pelo parser estrito S0
    assert!(
        parse_strict_json_object(br#"{"timeout_ms":1.5}"#, true).is_err(),
        "STR-019: número decimal deve ser rejeitado pelo parser estrito S0"
    );

    // STR-020: notação exponencial rejeitada pelo parser estrito S0
    assert!(
        parse_strict_json_object(br#"{"timeout_ms":1e3}"#, true).is_err(),
        "STR-020: notação exponencial deve ser rejeitada pelo parser estrito S0"
    );

    // STR-021: -0 rejeitado pelo parser estrito S0
    assert!(
        parse_strict_json_object(br#"{"max_connections":-0}"#, true).is_err(),
        "STR-021: -0 deve ser rejeitado pelo parser estrito S0"
    );

    // STR-022: números não finitos rejeitados pelo parser estrito S0
    for non_finite in [
        br#"{"max_connections":NaN}"#.as_slice(),
        br#"{"max_connections":Infinity}"#.as_slice(),
        br#"{"max_connections":-Infinity}"#.as_slice(),
    ] {
        assert!(
            parse_strict_json_object(non_finite, true).is_err(),
            "STR-022: número não finito deve ser rejeitado pelo parser estrito S0"
        );
    }

    // Regras adicionais S0: BOM, chaves duplicadas, non-NFC e raiz não-objeto
    let with_bom = b"\xEF\xBB\xBF{\"a\":1}";
    assert!(
        parse_strict_json_object(with_bom, true).is_err(),
        "S0: BOM UTF-8 deve ser rejeitado"
    );
    assert!(
        parse_strict_json_object(br#"{"a":1,"a":2}"#, true).is_err(),
        "S0: chaves duplicadas devem ser rejeitadas"
    );
    let non_nfc = "{\"k\":\"e\u{0301}\"}";
    assert!(
        parse_strict_json_object(non_nfc.as_bytes(), true).is_err(),
        "S0: string fora de Unicode NFC deve ser rejeitada"
    );
    assert!(
        parse_strict_json_object(br#"[1,2,3]"#, true).is_err(),
        "S0: raiz JSON não-objeto deve ser rejeitada"
    );
}

// ============================================================================
// Estágio S2 — Timestamps UTC, URIs Absolutas e `evidence_refs` (`STR-023..028`)
// ============================================================================

#[test]
fn s2_structural_timestamps_uris_and_evidence_refs_str_023_to_str_028() {
    let schema = load_ucf_manifest_schema();
    let ts_def = schema
        .pointer("/$defs/timestamp")
        .expect("$defs/timestamp deve existir");
    let uri_def = schema
        .pointer("/$defs/uri")
        .expect("$defs/uri deve existir");

    // STR-023: timestamp UTC com Z e calendário válido aceito
    for valid_ts in [
        "2026-12-29T18:00:00Z",
        "2024-02-29T23:59:59.123456Z",
        "2000-02-29T00:00:00Z",
    ] {
        validate_against_schema_node(&schema, ts_def, &json!(valid_ts), "$.timestamp")
            .unwrap_or_else(|err| {
                panic!("STR-023: timestamp UTC válido '{valid_ts}' rejeitado: {err}")
            });
    }

    // STR-024: timestamp com offset diferente de Z rejeitado
    for offset_ts in ["2026-12-29T18:00:00+00:00", "2026-12-29T15:00:00-03:00"] {
        assert!(
            validate_against_schema_node(&schema, ts_def, &json!(offset_ts), "$.timestamp")
                .is_err(),
            "STR-024: timestamp com offset '{offset_ts}' deve ser rejeitado"
        );
    }

    // STR-025: data impossível rejeitada pela asserção format=date-time
    for impossible_ts in [
        "2026-02-30T12:00:00Z",
        "2025-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-12-29T25:00:00Z",
    ] {
        assert!(
            validate_against_schema_node(&schema, ts_def, &json!(impossible_ts), "$.timestamp")
                .is_err(),
            "STR-025: data impossível '{impossible_ts}' deve ser rejeitada"
        );
    }

    // STR-026: URI absoluta válida aceita
    for valid_uri in [
        "https://arkhe.computer/schemas/ucf/v0.2",
        "urn:arkhe:evidence:01",
        "aos://fs/var/lib/arkhe/state",
    ] {
        validate_against_schema_node(&schema, uri_def, &json!(valid_uri), "$.uri").unwrap_or_else(
            |err| panic!("STR-026: URI absoluta válida '{valid_uri}' rejeitada: {err}"),
        );
    }

    // STR-027: URI relativa rejeitada
    for relative_uri in ["/schemas/ucf/v0.2", "./manifest.json", "relative/path"] {
        assert!(
            validate_against_schema_node(&schema, uri_def, &json!(relative_uri), "$.uri").is_err(),
            "STR-027: URI relativa '{relative_uri}' deve ser rejeitada"
        );
    }

    // STR-028: URI malformada rejeitada
    for malformed_uri in [
        "https://exa mple.com/a",
        "://missing-scheme",
        "1http://invalid-scheme-start.example",
        "https://example.com/%ZZ",
        "https://",
        "http:",
    ] {
        assert!(
            validate_against_schema_node(&schema, uri_def, &json!(malformed_uri), "$.uri").is_err(),
            "STR-028: URI malformada '{malformed_uri}' deve ser rejeitada"
        );
    }

    // C14N-B02: duplicata em identityProfile.evidence_refs rejeitada por uniqueItems: true
    let mut dup_evidence = minimal_valid_manifest_in_memory();
    dup_evidence["identity_profiles"][0]["evidence_refs"] = json!([
        "https://arkhe.computer/evidence/id-01",
        "https://arkhe.computer/evidence/id-01"
    ]);
    assert!(
        validate_against_schema_node(&schema, &schema, &dup_evidence, "$").is_err(),
        "C14N-B02: duplicata em identityProfile.evidence_refs deve ser rejeitada"
    );
}
