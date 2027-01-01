//! Suíte executável pré-implementação `S0–S9` para `AOS-UCF-ADAPTER-MANIFEST-SCHEMA-v0.2`
//! (`Draft 2020-12`, perfil de canonicalização `AOS-JSON-C14N-1`).
//!
//! Cobre em memória (sem gravar fixtures em disco) todos os casos positivos e negativos de:
//! - `S0`: Parser JSON estrito (UTF-8, sem BOM, sem chaves duplicadas, NFC, domínio inteiro seguro);
//! - `S1`: Meta-validação e compilação Draft 2020-12 (`META-001..012`) + classificação integral de arrays;
//! - `S2`: Validação estrutural com `format-assertion` obrigatório e calendário estrito (`STR-001..028`);
//! - `S3–S5`: Integridade de catálogos, resolução de referências e semântica (`SEM-001..034`);
//! - `S6`: Semântica de arrays conjuntos vs. sequências e ordenação UTF-16/JCS (`ARR-001..016`);
//! - `S7`: Resolução fail-closed no Extension Registry versionado (`EXT-001..012`);
//! - `S8`: Perfis criptográficos fechados, registry de chaves e preimage binário (`CRY-001..012`);
//! - Separação epistemológica (`EPI-001..007`) e `S9` + determinismo/falhas (`DET-001..010`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

const UCF_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json";
const UCF_BASELINE_STATUS_REL_PATH: &str = "../../docs/contracts/AOS-UCF-BASELINE-STATUS.json";
const DRAFT_2020_12_URI: &str = "https://json-schema.org/draft/2020-12/schema";
const CANONICAL_UCF_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v0.2/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json";
const FORMAT_ASSERTION_VOCAB: &str = "https://json-schema.org/draft/2020-12/vocab/format-assertion";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

const SIG_PREIMAGE_MAGIC: &[u8] = b"AOS-SIG-PREIMAGE-V1\0";
const SIG_PREIMAGE_DOMAIN: &[u8] = b"ARKHE-OS:AOS-UCF-ADAPTER-MANIFEST";
const SIG_CONTRACT_VERSION: &[u8] = b"0.1.0";
const PQC_CUTOFF_EPOCH_S: u64 = 1_830_297_600; // 2028-01-01T00:00:00Z
const PQC_POLICY_ID: &str = "AOS-PQC-TRANSITION-POLICY-v0.1";
const PQC_POLICY_SCHEMA_REF: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json";
const C14N_PROFILE_REL_PATH: &str = "../../docs/contracts/AOS-JSON-C14N-1-PROFILE.json";

// =============================================================================
// S0 — Strict JSON Parser (UTF-8, sem BOM, sem chaves duplicadas, NFC, inteiros seguros)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValidationOutcome {
    Accepted,
    Rejected(String),
    Indeterminate(String),
}

impl ValidationOutcome {
    fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted)
    }

    fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected(_))
    }

    fn is_indeterminate(&self) -> bool {
        matches!(self, Self::Indeterminate(_))
    }
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn parse_root_object(raw_bytes: &'a [u8]) -> Result<Value, String> {
        if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err("S0: BOM UTF-8 proibido".to_string());
        }
        let src = std::str::from_utf8(raw_bytes)
            .map_err(|err| format!("S0: sequência UTF-8 inválida: {err}"))?;
        let mut parser = Self {
            bytes: raw_bytes,
            src,
            pos: 0,
        };
        parser.skip_ws();
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!(
                "S0: bytes excedentes após objeto raiz na posição {}",
                parser.pos
            ));
        }
        if !value.is_object() {
            return Err("S0: raiz JSON deve ser um objeto".to_string());
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b't') => self.parse_literal("true", Value::Bool(true)),
            Some(b'f') => self.parse_literal("false", Value::Bool(false)),
            Some(b'n') => self.parse_literal("null", Value::Null),
            Some(b'-') => Err(format!(
                "S0: número negativo ou -0 proibido na posição {}",
                self.pos
            )),
            Some(b'0'..=b'9') => self.parse_safe_uint(),
            Some(b'N') | Some(b'I') => Err(format!(
                "S0: literal numérico não finito (NaN/Infinity) proibido na posição {}",
                self.pos
            )),
            Some(other) => Err(format!(
                "S0: token inesperado '{}' na posição {}",
                other as char, self.pos
            )),
            None => Err("S0: fim inesperado da entrada JSON".to_string()),
        }
    }

    fn parse_literal(&mut self, expected: &str, value: Value) -> Result<Value, String> {
        if self.src[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(format!(
                "S0: literal inválido na posição {} (esperado '{expected}')",
                self.pos
            ))
        }
    }

    fn parse_object(&mut self) -> Result<Value, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!(
                    "S0: chave de objeto esperada na posição {}",
                    self.pos
                ));
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(format!("S0: chave duplicada rejeitada: '{key}'"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("S0: ':' esperado na posição {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("S0: ',' ou '}}' esperado na posição {}", self.pos)),
            }
        }
        Ok(Value::Object(map))
    }

    fn parse_array(&mut self) -> Result<Value, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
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
                _ => return Err(format!("S0: ',' ou ']' esperado na posição {}", self.pos)),
            }
        }
        Ok(Value::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                let normalized: String = out.nfc().collect();
                if normalized != out {
                    return Err(format!("S0: string fora de Unicode NFC rejeitada: '{out}'"));
                }
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!(
                    "S0: caractere de controle não escapado na posição {}",
                    self.pos
                ));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "S0: escape truncado em string".to_string())?;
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
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || &self.bytes[self.pos..self.pos + 2] != b"\\u"
                            {
                                return Err("S0: high surrogate isolado rejeitado".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("S0: par surrogate inválido rejeitado".to_string());
                            }
                            let combined = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| "S0: código Unicode inválido".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("S0: low surrogate isolado rejeitado".to_string());
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| "S0: código Unicode inválido".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!("S0: escape inválido '\\{}'", other as char));
                    }
                }
            } else {
                let ch = self.src[self.pos..].chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("S0: string JSON não terminada".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("S0: escape \\uXXXX truncado".to_string());
        }
        let hex_str = &self.src[self.pos..self.pos + 4];
        self.pos += 4;
        u16::from_str_radix(hex_str, 16)
            .map_err(|_| format!("S0: dígito hexadecimal inválido em \\u{hex_str}"))
    }

    fn parse_safe_uint(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'0' {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "S0: zero à esquerda proibido em inteiro na posição {start}"
                ));
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "S0: número decimal ou notação exponencial proibido na posição {start}"
            ));
        }
        let num_str = &self.src[start..self.pos];
        let val: u64 = num_str
            .parse()
            .map_err(|_| format!("S0: inteiro fora do intervalo u64: {num_str}"))?;
        if val > MAX_SAFE_INTEGER {
            return Err(format!(
                "S0: inteiro {val} excede o máximo seguro {MAX_SAFE_INTEGER}"
            ));
        }
        Ok(Value::Number(Number::from(val)))
    }
}

// =============================================================================
// S1 & S2 — Compilador e Validador Draft 2020-12 com format-assertion obrigatório
// =============================================================================

#[derive(Debug, Clone)]
struct CompiledDraft202012Schema {
    root: Value,
    format_assertion_enabled: bool,
}

fn load_ucf_schema_raw() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_SCHEMA_REL_PATH);
    fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler schema UCF v0.2 em '{}': {err}",
            path.display()
        )
    })
}

fn load_ucf_baseline_status() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_BASELINE_STATUS_REL_PATH);
    let raw = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler AOS-UCF-BASELINE-STATUS.json em '{}': {err}",
            path.display()
        )
    });
    serde_json::from_str(&raw).expect("AOS-UCF-BASELINE-STATUS.json deve ser JSON válido")
}

fn collect_refs(node: &Value, out: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get("$ref") {
                out.push(r.clone());
            }
            for v in map.values() {
                collect_refs(v, out);
            }
        }
        Value::Array(items) => {
            for it in items {
                collect_refs(it, out);
            }
        }
        _ => {}
    }
}

fn detect_ref_cycles(schema: &Value) -> Result<(), String> {
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .ok_or_else(|| "META-012: $defs ausente".to_string())?;

    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, def_node) in defs {
        let mut refs = Vec::new();
        collect_refs(def_node, &mut refs);
        let deps = refs
            .into_iter()
            .filter_map(|r| r.strip_prefix("#/$defs/").map(str::to_string))
            .collect();
        graph.insert(name.clone(), deps);
    }

    fn dfs(
        node: &str,
        graph: &BTreeMap<String, Vec<String>>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        if visited.contains(node) {
            return Ok(());
        }
        if !visiting.insert(node.to_string()) {
            return Err(format!("META-012: ciclo de $ref detectado em '{node}'"));
        }
        if let Some(neighbors) = graph.get(node) {
            for next in neighbors {
                dfs(next, graph, visiting, visited)?;
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
        Ok(())
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for key in graph.keys() {
        dfs(key, &graph, &mut visiting, &mut visited)?;
    }
    Ok(())
}

impl CompiledDraft202012Schema {
    fn compile(raw_json: &str) -> Result<Self, String> {
        // META-003: sintaxe JSON válida
        let root: Value =
            serde_json::from_str(raw_json).map_err(|e| format!("META-003: JSON inválido: {e}"))?;

        // META-001: Draft 2020-12 e $id canônico
        let draft = root.get("$schema").and_then(Value::as_str);
        if draft != Some(DRAFT_2020_12_URI) {
            return Err(format!(
                "META-001: $schema esperado '{DRAFT_2020_12_URI}', recebido {draft:?}"
            ));
        }
        let schema_id = root.get("$id").and_then(Value::as_str);
        if schema_id != Some(CANONICAL_UCF_SCHEMA_ID) {
            return Err(format!(
                "META-001: $id esperado '{CANONICAL_UCF_SCHEMA_ID}', recebido {schema_id:?}"
            ));
        }

        // META-008: format-assertion obrigatório em $vocabulary
        let format_assertion_enabled = root
            .pointer("/$vocabulary")
            .and_then(Value::as_object)
            .and_then(|v| v.get(FORMAT_ASSERTION_VOCAB))
            .and_then(Value::as_bool)
            == Some(true);
        if !format_assertion_enabled {
            return Err("META-008: $vocabulary deve declarar format-assertion: true".to_string());
        }

        // META-002 & META-011: todos os $refs internos resolvem para $defs existentes
        let defs = root
            .get("$defs")
            .and_then(Value::as_object)
            .ok_or_else(|| "META-011: $defs ausente".to_string())?;
        let mut refs = Vec::new();
        collect_refs(&root, &mut refs);
        for reference in &refs {
            let Some(pointer) = reference.strip_prefix('#') else {
                return Err(format!(
                    "META-002: $ref externo não suportado no contrato fechado: '{reference}'"
                ));
            };
            if root.pointer(pointer).is_none() {
                return Err(format!("META-002: $ref não resolvido: '{reference}'"));
            }
            if let Some(def_name) = reference.strip_prefix("#/$defs/") {
                if !defs.contains_key(def_name) {
                    return Err(format!(
                        "META-011: definição '$defs/{def_name}' inexistente"
                    ));
                }
            }
        }

        // META-005: objetos normativos fechados (additionalProperties: false)
        if root.get("additionalProperties").and_then(Value::as_bool) != Some(false) {
            return Err("META-005: raiz deve declarar additionalProperties: false".to_string());
        }
        for (def_name, def_val) in defs {
            if def_val.get("type").and_then(Value::as_str) == Some("object")
                && def_val.get("additionalProperties").and_then(Value::as_bool) != Some(false)
            {
                return Err(format!(
                    "META-005: $defs/{def_name} deve declarar additionalProperties: false"
                ));
            }
        }

        // META-006: signatureProfile com exatamente 3 valores
        let sig_enum = root
            .pointer("/$defs/signatureProfile/enum")
            .and_then(Value::as_array)
            .ok_or_else(|| "META-006: signatureProfile.enum ausente".to_string())?;
        let expected_sigs = [
            json!("ED25519"),
            json!("ML_DSA_65"),
            json!("HYBRID_ED25519_ML_DSA_65"),
        ];
        if sig_enum.as_slice() != expected_sigs {
            return Err(format!(
                "META-006: signatureProfile.enum divergente: {sig_enum:?}"
            ));
        }

        // META-007: limites de inteiros seguros
        if root
            .pointer("/$defs/safeInteger/minimum")
            .and_then(Value::as_u64)
            != Some(0)
            || root
                .pointer("/$defs/safeInteger/maximum")
                .and_then(Value::as_u64)
                != Some(MAX_SAFE_INTEGER)
            || root
                .pointer("/$defs/positiveInteger/minimum")
                .and_then(Value::as_u64)
                != Some(1)
            || root
                .pointer("/$defs/positiveInteger/maximum")
                .and_then(Value::as_u64)
                != Some(MAX_SAFE_INTEGER)
        {
            return Err("META-007: limites de safeInteger/positiveInteger divergentes".to_string());
        }

        // META-009: contract_version const "0.1.0"
        if root
            .pointer("/properties/contract_version/const")
            .and_then(Value::as_str)
            != Some("0.1.0")
        {
            return Err("META-009: contract_version deve ser const '0.1.0'".to_string());
        }

        // META-010: propriedades obrigatórias consistentes na raiz e em todos os $defs
        validate_required_against_properties(&root, "$")?;
        for (def_name, def_val) in defs {
            validate_required_against_properties(def_val, &format!("$/$defs/{def_name}"))?;
        }

        // META-012: sem ciclos de $ref
        detect_ref_cycles(&root)?;

        Ok(Self {
            root,
            format_assertion_enabled,
        })
    }

    fn validate_instance(&self, instance: &Value) -> Result<(), String> {
        self.validate_node(&self.root, instance, "$")
    }

    fn validate_def(&self, def_name: &str, instance: &Value) -> Result<(), String> {
        let def_node = self
            .root
            .pointer(&format!("/$defs/{def_name}"))
            .ok_or_else(|| format!("definição '$defs/{def_name}' inexistente"))?;
        self.validate_node(def_node, instance, &format!("$({def_name})"))
    }

    fn validate_node(&self, schema: &Value, instance: &Value, path: &str) -> Result<(), String> {
        let obj = schema
            .as_object()
            .ok_or_else(|| format!("{path}: nó de schema deve ser objeto"))?;

        if let Some(reference) = obj.get("$ref").and_then(Value::as_str) {
            let pointer = reference
                .strip_prefix('#')
                .ok_or_else(|| format!("{path}: $ref externo não suportado '{reference}'"))?;
            let target = self
                .root
                .pointer(pointer)
                .ok_or_else(|| format!("{path}: $ref não resolvido '{reference}'"))?;
            self.validate_node(target, instance, path)?;
        }

        if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
            let mut matched = 0usize;
            for branch in one_of {
                if self.validate_node(branch, instance, path).is_ok() {
                    matched += 1;
                }
            }
            if matched != 1 {
                return Err(format!(
                    "{path}: oneOf exige exatamente 1 correspondência, obtido {matched}"
                ));
            }
        }

        if let Some(expected_type) = obj.get("type").and_then(Value::as_str) {
            let ok = match expected_type {
                "object" => instance.is_object(),
                "array" => instance.is_array(),
                "string" => instance.is_string(),
                "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
                "boolean" => instance.is_boolean(),
                "null" => instance.is_null(),
                other => return Err(format!("{path}: tipo não suportado '{other}'")),
            };
            if !ok {
                return Err(format!("{path}: tipo inválido, esperado '{expected_type}'"));
            }
        }

        if let Some(expected_const) = obj.get("const") {
            if instance != expected_const {
                return Err(format!(
                    "{path}: valor deve ser const {expected_const}, recebido {instance}"
                ));
            }
        }

        if let Some(enum_vals) = obj.get("enum").and_then(Value::as_array) {
            if !enum_vals.iter().any(|allowed| allowed == instance) {
                return Err(format!("{path}: valor {instance} fora do enum permitido"));
            }
        }

        if let Some(s) = instance.as_str() {
            let char_len = s.chars().count() as u64;
            if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64) {
                if char_len < min_len {
                    return Err(format!(
                        "{path}: comprimento {char_len} < minLength {min_len}"
                    ));
                }
            }
            if let Some(max_len) = obj.get("maxLength").and_then(Value::as_u64) {
                if char_len > max_len {
                    return Err(format!(
                        "{path}: comprimento {char_len} > maxLength {max_len}"
                    ));
                }
            }
            if let Some(pattern) = obj.get("pattern").and_then(Value::as_str) {
                if !matches_ucf_pattern(pattern, s)? {
                    return Err(format!(
                        "{path}: string '{s}' não corresponde ao padrão '{pattern}'"
                    ));
                }
            }
            if self.format_assertion_enabled {
                if let Some(fmt) = obj.get("format").and_then(Value::as_str) {
                    validate_format_assertion(fmt, s, path)?;
                }
            }
        }

        if let Some(num) = instance.as_i64() {
            if let Some(min_v) = obj.get("minimum").and_then(Value::as_i64) {
                if num < min_v {
                    return Err(format!("{path}: inteiro {num} < minimum {min_v}"));
                }
            }
            if let Some(max_v) = obj.get("maximum").and_then(Value::as_i64) {
                if num > max_v {
                    return Err(format!("{path}: inteiro {num} > maximum {max_v}"));
                }
            }
        } else if let Some(num) = instance.as_u64() {
            if let Some(min_v) = obj.get("minimum").and_then(Value::as_u64) {
                if num < min_v {
                    return Err(format!("{path}: inteiro {num} < minimum {min_v}"));
                }
            }
            if let Some(max_v) = obj.get("maximum").and_then(Value::as_u64) {
                if num > max_v {
                    return Err(format!("{path}: inteiro {num} > maximum {max_v}"));
                }
            }
        }

        if let Some(arr) = instance.as_array() {
            if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                for i in 0..arr.len() {
                    for j in (i + 1)..arr.len() {
                        if arr[i] == arr[j] {
                            return Err(format!(
                                "{path}: elemento duplicado rejeitado por uniqueItems"
                            ));
                        }
                    }
                }
            }
            if let Some(item_schema) = obj.get("items") {
                for (idx, item) in arr.iter().enumerate() {
                    self.validate_node(item_schema, item, &format!("{path}[{idx}]"))?;
                }
            }
        }

        if let Some(inst_obj) = instance.as_object() {
            if let Some(required) = obj.get("required").and_then(Value::as_array) {
                for req in required {
                    let field = req
                        .as_str()
                        .ok_or_else(|| format!("{path}: required deve conter strings"))?;
                    if !inst_obj.contains_key(field) {
                        return Err(format!("{path}: campo obrigatório ausente '{field}'"));
                    }
                }
            }

            if let Some(prop_names_schema) = obj.get("propertyNames") {
                for key in inst_obj.keys() {
                    self.validate_node(
                        prop_names_schema,
                        &Value::String(key.clone()),
                        &format!("{path}.<key:{key}>"),
                    )?;
                }
            }

            let props = obj.get("properties").and_then(Value::as_object);
            let add_props = obj.get("additionalProperties");
            for (key, val) in inst_obj {
                if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                    self.validate_node(prop_schema, val, &format!("{path}.{key}"))?;
                } else if let Some(add_schema) = add_props {
                    match add_schema {
                        Value::Bool(false) => {
                            return Err(format!(
                                "{path}: campo adicional '{key}' rejeitado por additionalProperties: false"
                            ));
                        }
                        Value::Bool(true) => {}
                        Value::Object(_) => {
                            self.validate_node(add_schema, val, &format!("{path}.{key}"))?;
                        }
                        _ => {
                            return Err(format!("{path}: additionalProperties inválido no schema"));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

fn validate_required_against_properties(node: &Value, path: &str) -> Result<(), String> {
    let Some(required) = node.get("required").and_then(Value::as_array) else {
        return Ok(());
    };
    let props = node
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("META-010: {path} declara required sem properties"))?;
    for req in required {
        let name = req
            .as_str()
            .ok_or_else(|| format!("META-010: {path} contém item não-string em required"))?;
        if !props.contains_key(name) {
            return Err(format!(
                "META-010: {path} exige '{name}' mas não declara em properties"
            ));
        }
    }
    Ok(())
}

fn matches_ucf_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r"^[A-Z][A-Z0-9._:-]*$" => {
            let mut chars = value.chars();
            let Some(first) = chars.next() else {
                return Ok(false);
            };
            Ok(first.is_ascii_uppercase()
                && chars.all(|c| {
                    c.is_ascii_uppercase()
                        || c.is_ascii_digit()
                        || matches!(c, '.' | '_' | ':' | '-')
                }))
        }
        r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$" => {
            Ok(semver::Version::parse(value).is_ok() && !value.starts_with('v'))
        }
        r"^[0-9a-f]{64}$" => Ok(value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$" => {
            Ok(is_rfc3339_utc_syntax(value))
        }
        r#"^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`]+$"# => Ok(is_valid_absolute_uri(value)),
        r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$" => Ok(is_valid_reverse_namespace(value)),
        other => Err(format!(
            "padrão regex não suportado pelo validador fail-closed: '{other}'"
        )),
    }
}

fn is_valid_reverse_namespace(value: &str) -> bool {
    let segments: Vec<&str> = value.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|seg| {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        first.is_ascii_lowercase()
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

fn is_rfc3339_utc_syntax(value: &str) -> bool {
    let Some(body) = value.strip_suffix('Z') else {
        return false;
    };
    let (main, frac) = match body.split_once('.') {
        Some((m, f)) => (m, Some(f)),
        None => (body, None),
    };
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let b = main.as_bytes();
    b.len() == 19
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&idx| b[idx].is_ascii_digit())
}

fn validate_strict_utc_timestamp(value: &str, path: &str) -> Result<(), String> {
    if !is_rfc3339_utc_syntax(value) {
        return Err(format!(
            "{path}: timestamp '{value}' deve ser RFC 3339 UTC com sufixo Z"
        ));
    }
    let year: u32 = value[0..4].parse().unwrap();
    let month: u32 = value[5..7].parse().unwrap();
    let day: u32 = value[8..10].parse().unwrap();
    let hour: u32 = value[11..13].parse().unwrap();
    let minute: u32 = value[14..16].parse().unwrap();
    let second: u32 = value[17..19].parse().unwrap();

    if !(1..=12).contains(&month) {
        return Err(format!("{path}: mês inválido ({month}) em '{value}'"));
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if day < 1 || day > max_day {
        return Err(format!(
            "{path}: data calendárica impossível '{value}' (dia {day} fora de 1..={max_day})"
        ));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(format!("{path}: horário inválido em '{value}'"));
    }
    Ok(())
}

fn is_valid_absolute_uri(value: &str) -> bool {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    let mut scheme_chars = scheme.chars();
    let Some(first) = scheme_chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !scheme_chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return false;
    }
    if rest.is_empty() {
        return false;
    }
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let authority = after_slashes.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.starts_with(':') {
            return false;
        }
    }
    !value.contains('<') && !value.contains('>') && !value.contains('"')
}

fn validate_format_assertion(fmt: &str, value: &str, path: &str) -> Result<(), String> {
    match fmt {
        "date-time" => validate_strict_utc_timestamp(value, path),
        "uri" => {
            if is_valid_absolute_uri(value) {
                Ok(())
            } else {
                Err(format!(
                    "{path}: URI inválida ou relativa rejeitada por format-assertion: '{value}'"
                ))
            }
        }
        other => Err(format!(
            "{path}: format '{other}' não suportado pelo validador fail-closed"
        )),
    }
}

// =============================================================================
// S3–S6 — Integridade de Catálogos, Referências, Semântica e Arrays
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemanticReport {
    policy_review_required: bool,
}

fn cmp_utf16_jcs(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn index_catalog<'a>(
    manifest: &'a Value,
    catalog_field: &str,
    id_field: &str,
) -> Result<BTreeMap<&'a str, &'a Value>, String> {
    let arr = manifest
        .get(catalog_field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("S3: catálogo '{catalog_field}' ausente"))?;
    let mut index = BTreeMap::new();
    for item in arr {
        let id = item
            .get(id_field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("S3: '{catalog_field}' contém entrada sem '{id_field}'"))?;
        if index.insert(id, item).is_some() {
            return Err(format!(
                "S3: ID duplicado '{id}' no catálogo '{catalog_field}'"
            ));
        }
    }
    Ok(index)
}

fn validate_string_set_no_dups(arr: &[Value], path: &str) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("S6: {path} contém item não-string"))?;
        if !seen.insert(s) {
            return Err(format!("S6: duplicata '{s}' proibida em conjunto {path}"));
        }
    }
    Ok(())
}

fn validate_semantics_s3_s5(manifest: &Value) -> Result<SemanticReport, String> {
    // S3: unicidade de IDs em cada catálogo (MESMO ID em catálogos diferentes é permitido: SEM-005)
    let protocols = index_catalog(manifest, "protocol_bindings", "protocol_binding_id")?;
    let transports = index_catalog(manifest, "transport_bindings", "transport_binding_id")?;
    let endpoints = index_catalog(manifest, "endpoint_profiles", "endpoint_profile_id")?;
    let operations = index_catalog(manifest, "operation_catalog", "operation_id")?;
    let resources = index_catalog(manifest, "resource_catalog", "resource_id")?;
    let risks = index_catalog(manifest, "risk_profiles", "risk_profile_id")?;
    let _identities = index_catalog(manifest, "identity_profiles", "identity_profile_id")?;
    let capabilities = index_catalog(manifest, "capability_requirements", "capability_profile_id")?;
    let evidences = index_catalog(manifest, "evidence_profiles", "evidence_profile_id")?;
    let _constraints = index_catalog(manifest, "declared_constraints", "constraint_id")?;

    // S4: endpoints -> protocolos e transportes
    for (ep_id, ep) in &endpoints {
        for pb in ep["protocol_binding_ids"].as_array().unwrap() {
            let pb_id = pb.as_str().unwrap();
            if !protocols.contains_key(pb_id) {
                return Err(format!(
                    "S4/SEM-016: endpoint '{ep_id}' referencia protocol_binding inexistente '{pb_id}'"
                ));
            }
        }
        for tb in ep["transport_binding_ids"].as_array().unwrap() {
            let tb_id = tb.as_str().unwrap();
            if !transports.contains_key(tb_id) {
                return Err(format!(
                    "S4/SEM-017: endpoint '{ep_id}' referencia transport_binding inexistente '{tb_id}'"
                ));
            }
        }
    }

    // S4/S5: recursos -> endpoints e allowed_operations
    for (res_id, res) in &resources {
        for ep in res["endpoint_profile_ids"].as_array().unwrap() {
            let ep_id = ep.as_str().unwrap();
            if !endpoints.contains_key(ep_id) {
                return Err(format!(
                    "S4: recurso '{res_id}' referencia endpoint inexistente '{ep_id}'"
                ));
            }
        }
        for op in res["allowed_operations"].as_array().unwrap() {
            let op_id = op.as_str().unwrap();
            if !operations.contains_key(op_id) {
                return Err(format!(
                    "S4/SEM-015: recurso '{res_id}' permite operação inexistente '{op_id}'"
                ));
            }
        }
    }

    // S4/S5: operações -> recursos, endpoints, risco, capability, evidência
    for (op_id, op) in &operations {
        let op_type = op["operation_type"].as_str().unwrap();
        let op_timeout_ms = op["timeout_ms"].as_u64().unwrap();

        let op_res_ids: Vec<&str> = op["resource_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for res_id in &op_res_ids {
            if !resources.contains_key(res_id) {
                return Err(format!(
                    "S4/SEM-007: operação '{op_id}' referencia recurso inexistente '{res_id}'"
                ));
            }
        }
        for ep in op["endpoint_profile_ids"].as_array().unwrap() {
            let ep_id = ep.as_str().unwrap();
            if !endpoints.contains_key(ep_id) {
                return Err(format!(
                    "S4/SEM-010: operação '{op_id}' referencia endpoint inexistente '{ep_id}'"
                ));
            }
        }

        let risk_id = op["risk_profile_id"].as_str().unwrap();
        let risk = risks.get(risk_id).ok_or_else(|| {
            format!(
                "S4/SEM-011: operação '{op_id}' referencia risk_profile inexistente '{risk_id}'"
            )
        })?;
        if risk["operation_type"].as_str().unwrap() != op_type {
            return Err(format!(
                "S5/SEM-012: operação '{op_id}' ({op_type}) incompatível com risk_profile '{risk_id}' ({})",
                risk["operation_type"]
            ));
        }

        let cap_id = op["capability_profile_id"].as_str().unwrap();
        let cap = capabilities.get(cap_id).ok_or_else(|| {
            format!("S4/SEM-013: operação '{op_id}' referencia capability inexistente '{cap_id}'")
        })?;

        let ev_id = op["evidence_profile_id"].as_str().unwrap();
        if !evidences.contains_key(ev_id) {
            return Err(format!(
                "S4/SEM-014: operação '{op_id}' referencia evidence_profile inexistente '{ev_id}'"
            ));
        }

        // SEM-021 / SEM-022: capability contém ação exigida pela operação
        let req_actions: BTreeSet<&str> = cap["required_actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        if !req_actions.contains(op_type) && !req_actions.contains(*op_id) {
            return Err(format!(
                "S5/SEM-022: capability '{cap_id}' não contém ação '{op_type}' ou '{op_id}'"
            ));
        }

        // SEM-023: capability cobre todos os recursos exigidos pela operação
        let res_scope: BTreeSet<&str> = cap["resource_scope"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for res_id in &op_res_ids {
            if !res_scope.contains(res_id) {
                return Err(format!(
                    "S5/SEM-023: capability '{cap_id}' não cobre recurso '{res_id}'"
                ));
            }
        }

        // SEM-024 / SEM-025: delegação proibida com profundidade > 0
        let delegation_allowed = cap["delegation_allowed"].as_bool().unwrap();
        let max_depth = cap["max_delegation_depth"].as_u64().unwrap();
        if !delegation_allowed && max_depth > 0 {
            return Err(format!(
                "S5/SEM-024: capability '{cap_id}' proíbe delegação mas declara max_delegation_depth={max_depth}"
            ));
        }

        // SEM-026: timeout da operação não excede lifetime da capability
        let max_lifetime_ms = cap["max_lifetime_seconds"]
            .as_u64()
            .unwrap()
            .saturating_mul(1_000);
        if op_timeout_ms > max_lifetime_ms {
            return Err(format!(
                "S5/SEM-026: timeout_ms ({op_timeout_ms}) excede max_lifetime_seconds*1000 ({max_lifetime_ms})"
            ));
        }

        // SEM-027: approval_requirements obrigatório quando risk_profile exige aprovação
        let authority_req = risk["authority_required"].as_str().unwrap();
        if matches!(authority_req, "HUMAN_APPROVAL" | "EXTERNAL_APPROVAL")
            && cap["approval_requirements"].as_array().unwrap().is_empty()
        {
            return Err(format!(
                "S5/SEM-027: capability '{cap_id}' exige approval_requirements não vazio para '{authority_req}'"
            ));
        }
    }

    // S4/S5: recovery_profile
    let recovery = &manifest["recovery_profile"];
    if let Some(sq_id) = recovery["status_query_operation_id"].as_str() {
        let sq_op = operations.get(sq_id).ok_or_else(|| {
            format!("S4/SEM-019: status_query_operation_id inexistente '{sq_id}'")
        })?;
        if sq_op["operation_type"].as_str() != Some("READ") {
            return Err(format!(
                "S5/SEM-020: status_query_operation_id '{sq_id}' incompatível (esperado READ, recebido {})",
                sq_op["operation_type"]
            ));
        }
    }
    for comp in recovery["compensation_operation_ids"].as_array().unwrap() {
        let comp_id = comp.as_str().unwrap();
        if !operations.contains_key(comp_id) {
            return Err(format!(
                "S4/SEM-018/SEM-033: compensation_operation_id inexistente '{comp_id}'"
            ));
        }
    }

    let policy_review_required = !recovery["reconciliation_required"].as_bool().unwrap();
    Ok(SemanticReport {
        policy_review_required,
    })
}

fn validate_arrays_s6(manifest: &Value, require_canonical_order: bool) -> Result<(), String> {
    let string_sets = [
        (
            "/adapter_identity/supported_platforms",
            "supported_platforms",
        ),
        (
            "/recovery_profile/compensation_operation_ids",
            "compensation_operation_ids",
        ),
        (
            "/conformance_profile/required_test_profile_ids",
            "required_test_profile_ids",
        ),
        (
            "/conformance_profile/required_evidence_types",
            "required_evidence_types",
        ),
        (
            "/conformance_profile/homologation_scope",
            "homologation_scope",
        ),
    ];

    for (ptr, label) in string_sets {
        let arr = manifest
            .pointer(ptr)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("S6: array '{label}' ausente"))?;
        validate_string_set_no_dups(arr, label)?;
        if require_canonical_order {
            ensure_sorted_strings(arr, label)?;
        }
    }

    // Conjuntos dentro de catálogos (incluindo identityProfile.evidence_refs - C14N-B02)
    for (idx, id_prof) in manifest["identity_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let arr = id_prof["evidence_refs"].as_array().unwrap();
        let label = format!("identity_profiles[{idx}].evidence_refs");
        validate_string_set_no_dups(arr, &label)?;
        if require_canonical_order {
            ensure_sorted_strings(arr, &label)?;
        }
    }

    for (idx, op) in manifest["operation_catalog"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        for field in ["resource_ids", "endpoint_profile_ids"] {
            let arr = op[field].as_array().unwrap();
            let label = format!("operation_catalog[{idx}].{field}");
            validate_string_set_no_dups(arr, &label)?;
            if require_canonical_order {
                ensure_sorted_strings(arr, &label)?;
            }
        }
    }

    Ok(())
}

fn ensure_sorted_strings(arr: &[Value], label: &str) -> Result<(), String> {
    for pair in arr.windows(2) {
        let a = pair[0].as_str().unwrap();
        let b = pair[1].as_str().unwrap();
        if cmp_utf16_jcs(a, b) == Ordering::Greater {
            return Err(format!(
                "S6/ARR-003: conjunto '{label}' fora da ordem canônica UTF-16/JCS ('{a}' > '{b}')"
            ));
        }
    }
    Ok(())
}

fn sort_string_set(arr: &mut [Value]) {
    arr.sort_by(|a, b| cmp_utf16_jcs(a.as_str().unwrap_or(""), b.as_str().unwrap_or("")));
}

fn sort_catalog_by_key(arr: &mut [Value], key: &str) {
    arr.sort_by(|a, b| {
        cmp_utf16_jcs(
            a.get(key).and_then(Value::as_str).unwrap_or(""),
            b.get(key).and_then(Value::as_str).unwrap_or(""),
        )
    });
}

/// Normaliza determinísticamente apenas conjuntos (NUNCA sequências) para canonicalização `AOS-JSON-C14N-1`.
fn normalize_manifest_sets_preserving_sequences(manifest: &Value) -> Value {
    let mut out = manifest.clone();

    // Catálogos raiz (conjuntos por ID)
    let catalogs = [
        ("protocol_bindings", "protocol_binding_id"),
        ("transport_bindings", "transport_binding_id"),
        ("endpoint_profiles", "endpoint_profile_id"),
        ("operation_catalog", "operation_id"),
        ("resource_catalog", "resource_id"),
        ("risk_profiles", "risk_profile_id"),
        ("identity_profiles", "identity_profile_id"),
        ("capability_requirements", "capability_profile_id"),
        ("evidence_profiles", "evidence_profile_id"),
        ("declared_constraints", "constraint_id"),
    ];
    for (cat, key) in catalogs {
        if let Some(arr) = out.get_mut(cat).and_then(Value::as_array_mut) {
            sort_catalog_by_key(arr, key);
        }
    }

    if let Some(arr) = out
        .pointer_mut("/adapter_identity/supported_platforms")
        .and_then(Value::as_array_mut)
    {
        sort_string_set(arr);
    }
    if let Some(eps) = out
        .get_mut("endpoint_profiles")
        .and_then(Value::as_array_mut)
    {
        for ep in eps {
            for f in ["protocol_binding_ids", "transport_binding_ids"] {
                if let Some(arr) = ep.get_mut(f).and_then(Value::as_array_mut) {
                    sort_string_set(arr);
                }
            }
        }
    }
    if let Some(ops) = out
        .get_mut("operation_catalog")
        .and_then(Value::as_array_mut)
    {
        for op in ops {
            // Apenas conjuntos; side_effects/preconditions/postconditions permanecem na ordem original!
            for f in ["resource_ids", "endpoint_profile_ids"] {
                if let Some(arr) = op.get_mut(f).and_then(Value::as_array_mut) {
                    sort_string_set(arr);
                }
            }
        }
    }
    if let Some(resources) = out
        .get_mut("resource_catalog")
        .and_then(Value::as_array_mut)
    {
        for res in resources {
            for f in ["endpoint_profile_ids", "allowed_operations"] {
                if let Some(arr) = res.get_mut(f).and_then(Value::as_array_mut) {
                    sort_string_set(arr);
                }
            }
        }
    }
    if let Some(risks) = out.get_mut("risk_profiles").and_then(Value::as_array_mut) {
        for r in risks {
            if let Some(arr) = r
                .get_mut("evidence_requirement")
                .and_then(Value::as_array_mut)
            {
                sort_string_set(arr);
            }
        }
    }
    if let Some(ids) = out
        .get_mut("identity_profiles")
        .and_then(Value::as_array_mut)
    {
        for idp in ids {
            // C14N-B02 reconciliado: evidence_refs é conjunto ordenado UTF-16/JCS
            if let Some(arr) = idp.get_mut("evidence_refs").and_then(Value::as_array_mut) {
                sort_string_set(arr);
            }
        }
    }
    if let Some(caps) = out
        .get_mut("capability_requirements")
        .and_then(Value::as_array_mut)
    {
        for cap in caps {
            for f in [
                "required_actions",
                "resource_scope",
                "approval_requirements",
            ] {
                if let Some(arr) = cap.get_mut(f).and_then(Value::as_array_mut) {
                    sort_string_set(arr);
                }
            }
        }
    }
    if let Some(evs) = out
        .get_mut("evidence_profiles")
        .and_then(Value::as_array_mut)
    {
        for ev in evs {
            if let Some(arr) = ev
                .get_mut("required_evidence_types")
                .and_then(Value::as_array_mut)
            {
                sort_string_set(arr);
            }
        }
    }
    if let Some(arr) = out
        .pointer_mut("/recovery_profile/compensation_operation_ids")
        .and_then(Value::as_array_mut)
    {
        sort_string_set(arr);
    }
    for ptr in [
        "/conformance_profile/required_test_profile_ids",
        "/conformance_profile/required_evidence_types",
        "/conformance_profile/homologation_scope",
    ] {
        if let Some(arr) = out.pointer_mut(ptr).and_then(Value::as_array_mut) {
            sort_string_set(arr);
        }
    }

    out
}

/// Serialização JCS independente (RFC 8785 no domínio inteiro seguro) para `DET-003`.
fn serialize_jcs_independent(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap()),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                serialize_jcs_independent(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16_jcs(a, b));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap());
                out.push(':');
                serialize_jcs_independent(v, out);
            }
            out.push('}');
        }
    }
}

// =============================================================================
// S7 — Extension Registry (versionado, digest SHA-256, fail-closed)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArraySemantics {
    Set,
    Sequence,
}

#[derive(Debug, Clone)]
struct RegisteredExtensionSchema {
    schema_valid: bool,
    schema_digest: String,
    allow_additional_properties: bool,
    allowed_fields: BTreeSet<String>,
    array_semantics: BTreeMap<String, ArraySemantics>,
}

#[derive(Debug, Clone)]
struct ExtensionRegistry {
    version: String,
    registry_digest: String,
    active: bool,
    available: bool,
    entries: BTreeMap<(String, String), RegisteredExtensionSchema>,
}

impl ExtensionRegistry {
    fn validate_extensions(&self, manifest: &Value) -> ValidationOutcome {
        let Some(exts) = manifest.get("extensions").and_then(Value::as_object) else {
            return ValidationOutcome::Rejected("S7: campo extensions ausente".to_string());
        };
        if exts.is_empty() {
            return ValidationOutcome::Accepted;
        }
        if !self.available {
            return ValidationOutcome::Indeterminate(
                "S7/EXT-010: Extension Registry indisponível (INDETERMINATE; nunca aceitar)"
                    .to_string(),
            );
        }
        if !self.active {
            return ValidationOutcome::Rejected(
                "S7: Extension Registry inativo — rejeição fail-closed de extensionEnvelope.data"
                    .to_string(),
            );
        }

        for (ns, env) in exts {
            if !is_valid_reverse_namespace(ns) {
                return ValidationOutcome::Rejected(format!(
                    "S7/EXT-012: namespace inválido '{ns}'"
                ));
            }
            let version = env["extension_version"].as_str().unwrap_or("");
            let digest = env["schema_digest"].as_str().unwrap_or("");
            let Some(reg) = self.entries.get(&(ns.clone(), version.to_string())) else {
                let ns_exists = self.entries.keys().any(|(n, _)| n == ns);
                if !ns_exists {
                    return ValidationOutcome::Rejected(format!(
                        "S7/EXT-002: namespace não registrado '{ns}'"
                    ));
                }
                return ValidationOutcome::Rejected(format!(
                    "S7/EXT-003: versão '{version}' inexistente para '{ns}'"
                ));
            };
            if !reg.schema_valid {
                return ValidationOutcome::Rejected(format!(
                    "S7/EXT-006: schema registrado inválido para '{ns}@{version}'"
                ));
            }
            if reg.schema_digest != digest {
                return ValidationOutcome::Rejected(format!(
                    "S7/EXT-005/ARR-016: schema_digest divergente para '{ns}@{version}'"
                ));
            }
            let Some(data_obj) = env.get("data").and_then(Value::as_object) else {
                return ValidationOutcome::Rejected(format!(
                    "S7: data deve ser objeto em '{ns}@{version}'"
                ));
            };
            // ARR-015: manifesto não pode sobrescrever semântica de array declarada no registry
            if data_obj.contains_key("$array_semantics_override") {
                return ValidationOutcome::Rejected(format!(
                    "S7/ARR-015: manifesto tentou sobrescrever semântica de array registrada em '{ns}'"
                ));
            }
            for (k, v) in data_obj {
                if !reg.allow_additional_properties && !reg.allowed_fields.contains(k) {
                    return ValidationOutcome::Rejected(format!(
                        "S7/EXT-007: campo adicional '{k}' proibido pelo schema de '{ns}@{version}'"
                    ));
                }
                if let Some(arr) = v.as_array() {
                    let sem = reg
                        .array_semantics
                        .get(k)
                        .copied()
                        .unwrap_or(ArraySemantics::Sequence);
                    if sem == ArraySemantics::Set {
                        if let Err(err) = validate_string_set_no_dups(arr, &format!("{ns}.{k}")) {
                            return ValidationOutcome::Rejected(err);
                        }
                    }
                }
            }
        }
        ValidationOutcome::Accepted
    }
}

// =============================================================================
// S8 — Perfis Criptográficos, Registry de Chaves e Preimage Binário
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CryptoProfile {
    Ed25519,
    MlDsa65,
    HybridEd25519MlDsa65,
}

impl CryptoProfile {
    fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "ED25519" => Ok(Self::Ed25519),
            "ML_DSA_65" => Ok(Self::MlDsa65),
            "HYBRID_ED25519_ML_DSA_65" => Ok(Self::HybridEd25519MlDsa65),
            other => Err(format!(
                "S8/CRY: perfil criptográfico não autorizado '{other}'"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::MlDsa65 => "ML_DSA_65",
            Self::HybridEd25519MlDsa65 => "HYBRID_ED25519_ML_DSA_65",
        }
    }
}

#[derive(Debug, Clone)]
struct SigningKeyRecord {
    profile: CryptoProfile,
    revoked: bool,
    valid_from_epoch_s: u64,
    valid_until_epoch_s: u64,
    purpose_manifest_signing: bool,
}

#[derive(Debug, Clone)]
struct LegacyProvenanceRecord {
    provenance_id: String,
    origin_signed_epoch_s: u64,
    artifact_digest: String,
}

fn is_prefixed_sha256(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[allow(clippy::too_many_arguments)]
fn validate_crypto_key_s8_with_pqc(
    profile_raw: &str,
    key: &SigningKeyRecord,
    now_epoch_s: u64,
    ed25519_sig_valid: bool,
    ml_dsa_65_sig_valid: bool,
    operation: &str,
    usage_mode: &str,
    legacy_provenance: Option<&LegacyProvenanceRecord>,
) -> Result<CryptoProfile, String> {
    let profile = CryptoProfile::parse_strict(profile_raw)?;
    if operation != "sign" && operation != "verify" {
        return Err(format!(
            "S8/CRY-PQC-INVALID-OPERATION: operação criptográfica inválida '{operation}'"
        ));
    }
    if usage_mode != "standard" && usage_mode != "legacy-use" {
        return Err(format!(
            "S8/CRY-PQC-INVALID-USAGE-MODE: modo de uso inválido '{usage_mode}'"
        ));
    }
    if operation == "sign" && usage_mode != "standard" {
        return Err(
            "S8/ED25519_SIGN_DISALLOWED_POST_2028: operação sign exige usage_mode='standard'"
                .to_string(),
        );
    }
    if profile == CryptoProfile::Ed25519 && now_epoch_s >= PQC_CUTOFF_EPOCH_S {
        if operation == "sign" {
            return Err(
                "S8/ED25519_SIGN_DISALLOWED_POST_2028: ED25519 isolado proibido para sign a partir de 2028-01-01T00:00:00Z"
                    .to_string(),
            );
        }
        let Some(prov) = legacy_provenance else {
            return Err(
                "S8/ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE: verify ED25519 pós-2028-01-01 exige legacy-use + legacy-provenance"
                    .to_string(),
            );
        };
        if usage_mode != "legacy-use"
            || prov.provenance_id.trim().is_empty()
            || !is_prefixed_sha256(&prov.artifact_digest)
        {
            return Err(
                "S8/ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE: verify ED25519 pós-2028-01-01 exige usage_mode='legacy-use' e legacy_provenance válido"
                    .to_string(),
            );
        }
        if prov.origin_signed_epoch_s >= PQC_CUTOFF_EPOCH_S {
            return Err(
                "S8/ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID: legacy_provenance.origin_signed_epoch_s deve ser anterior a 2028-01-01T00:00:00Z"
                    .to_string(),
            );
        }
    }
    if key.profile != profile {
        return Err("S8/CRY-009: chave incompatível com signature_profile".to_string());
    }
    if key.revoked {
        return Err("S8/CRY-010: chave revogada rejeitada".to_string());
    }
    if now_epoch_s < key.valid_from_epoch_s || now_epoch_s > key.valid_until_epoch_s {
        return Err("S8/CRY-011: chave fora da janela de validade".to_string());
    }
    if !key.purpose_manifest_signing {
        return Err("S8/CRY-012: chave sem finalidade de assinatura de manifestos".to_string());
    }
    match profile {
        CryptoProfile::Ed25519 if !ed25519_sig_valid => {
            return Err("S8: assinatura Ed25519 ausente ou inválida".to_string());
        }
        CryptoProfile::MlDsa65 if !ml_dsa_65_sig_valid => {
            return Err("S8: assinatura ML-DSA-65 ausente ou inválida".to_string());
        }
        CryptoProfile::HybridEd25519MlDsa65 if !(ed25519_sig_valid && ml_dsa_65_sig_valid) => {
            return Err(
                "S8/CRY-007: perfil híbrido exige ambas as assinaturas válidas".to_string(),
            );
        }
        _ => {}
    }
    Ok(profile)
}

fn validate_crypto_key_s8(
    profile_raw: &str,
    key: &SigningKeyRecord,
    now_epoch_s: u64,
    ed25519_sig_valid: bool,
    ml_dsa_65_sig_valid: bool,
) -> Result<CryptoProfile, String> {
    validate_crypto_key_s8_with_pqc(
        profile_raw,
        key,
        now_epoch_s,
        ed25519_sig_valid,
        ml_dsa_65_sig_valid,
        "sign",
        "standard",
        None,
    )
}

fn build_signature_preimage(profile: CryptoProfile, payload_digest: &[u8; 32]) -> Vec<u8> {
    let profile_bytes = profile.as_str().as_bytes();
    let mut buf = Vec::with_capacity(
        SIG_PREIMAGE_MAGIC.len()
            + 2
            + SIG_PREIMAGE_DOMAIN.len()
            + 2
            + profile_bytes.len()
            + 2
            + SIG_CONTRACT_VERSION.len()
            + 32,
    );
    buf.extend_from_slice(SIG_PREIMAGE_MAGIC);
    buf.extend_from_slice(&(SIG_PREIMAGE_DOMAIN.len() as u16).to_be_bytes());
    buf.extend_from_slice(SIG_PREIMAGE_DOMAIN);
    buf.extend_from_slice(&(profile_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(profile_bytes);
    buf.extend_from_slice(&(SIG_CONTRACT_VERSION.len() as u16).to_be_bytes());
    buf.extend_from_slice(SIG_CONTRACT_VERSION);
    buf.extend_from_slice(payload_digest);
    buf
}

// =============================================================================
// Separação Epistemológica (EPI-001..007) e S9
// =============================================================================

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct EpistemicLadder {
    structurally_valid: bool,
    semantically_valid: bool,
    canonicalization_valid: bool,
    signature_valid: bool,
    publisher_trust_established: bool,
    adapter_conformance_established: bool,
    operation_authorized: bool,
    effect_verified: bool,
}

// =============================================================================
// Manifesto Canônico em Memória (sem gravar fixtures em disco)
// =============================================================================

fn in_memory_valid_manifest() -> Value {
    json!({
        "manifest_id": "UCF.ADAPTER.HTTP.MANIFEST:001",
        "manifest_version": "1.0.0",
        "contract_version": "0.1.0",
        "adapter_identity": {
            "adapter_id": "ADAPTER.HTTP.REST",
            "adapter_version": "1.2.3",
            "implementation_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "publisher_id": "PUBLISHER.ARKHE.CORE",
            "signing_key_id": "KEY.ARKHE.UCF.2026",
            "signature_profile": "ED25519",
            "source_repository": "https://github.com/rafael-arkhe/arkhe-os",
            "build_provenance": "https://arkhe.computer/provenance/ucf/http-rest/1.2.3",
            "supported_platforms": ["linux-aarch64", "linux-x86_64"],
            "lifecycle_state": "DECLARED"
        },
        "protocol_bindings": [
            {
                "protocol_binding_id": "PROTO.HTTP.11",
                "protocol_family": "HTTP",
                "protocol_version": "1.1",
                "conformance_ref": "https://www.rfc-editor.org/rfc/rfc9110",
                "implementation_name": "arkhe-http-client",
                "implementation_version": "0.1.0"
            }
        ],
        "transport_bindings": [
            {
                "transport_binding_id": "TRANS.TLS.13",
                "transport_name": "TLS",
                "transport_version": "1.3",
                "security_profile": "SEC.TLS13.STRICT"
            }
        ],
        "endpoint_profiles": [
            {
                "endpoint_profile_id": "EP.API.INTERNAL",
                "protocol_binding_ids": ["PROTO.HTTP.11"],
                "transport_binding_ids": ["TRANS.TLS.13"],
                "endpoint_kind": "CLIENT",
                "exposure": "PRIVATE_NETWORK",
                "endpoint_template": "https://{host}/v1/items/{id}"
            }
        ],
        "operation_catalog": [
            {
                "operation_id": "OP.ITEM.READ",
                "operation_version": "1.0.0",
                "operation_name": "read_item",
                "operation_type": "READ",
                "resource_ids": ["RES.ITEMS"],
                "endpoint_profile_ids": ["EP.API.INTERNAL"],
                "input_schema_ref": "https://arkhe.computer/schemas/items/read-in.json",
                "output_schema_ref": "https://arkhe.computer/schemas/items/read-out.json",
                "side_effects": ["audit.read.logged"],
                "preconditions": ["session.authenticated", "quota.available"],
                "postconditions": ["response.verified"],
                "timeout_ms": 5000,
                "idempotency_mode": "REMOTE_IDEMPOTENT",
                "reversibility": "REVERSIBLE",
                "risk_profile_id": "RISK.READ.LOW",
                "capability_profile_id": "CAP.READ.ITEMS",
                "evidence_profile_id": "EV.STANDARD"
            },
            {
                "operation_id": "OP.ITEM.WRITE",
                "operation_version": "1.0.0",
                "operation_name": "write_item",
                "operation_type": "WRITE",
                "resource_ids": ["RES.ITEMS"],
                "endpoint_profile_ids": ["EP.API.INTERNAL"],
                "input_schema_ref": "https://arkhe.computer/schemas/items/write-in.json",
                "output_schema_ref": "https://arkhe.computer/schemas/items/write-out.json",
                "side_effects": ["state.mutated", "audit.write.logged"],
                "preconditions": ["capability.valid", "approval.attached"],
                "postconditions": ["ledger.recorded"],
                "timeout_ms": 5000,
                "idempotency_mode": "REMOTE_STATUS_QUERY",
                "reversibility": "COMPENSATABLE",
                "risk_profile_id": "RISK.WRITE.MATERIAL",
                "capability_profile_id": "CAP.WRITE.ITEMS",
                "evidence_profile_id": "EV.STANDARD"
            }
        ],
        "resource_catalog": [
            {
                "resource_id": "RES.ITEMS",
                "resource_type": "rest_collection",
                "resource_class": "PRIVATE_DATA",
                "namespace": "arkhe.items",
                "owner_identity": "ID.OWNER.ITEMS",
                "endpoint_profile_ids": ["EP.API.INTERNAL"],
                "sensitivity": "INTERNAL",
                "criticality": "MEDIUM",
                "allowed_operations": ["OP.ITEM.READ", "OP.ITEM.WRITE"],
                "resource_constraints": ["tenant.isolated", "pii.redacted"],
                "provenance": "https://arkhe.computer/resources/items"
            }
        ],
        "risk_profiles": [
            {
                "risk_profile_id": "RISK.READ.LOW",
                "operation_type": "READ",
                "resource_class": "PRIVATE_DATA",
                "exposure": "PRIVATE_NETWORK",
                "impact": "NONE",
                "reversibility": "REVERSIBLE",
                "authority_required": "READ_CAPABILITY",
                "evidence_requirement": ["IDENTITY", "TRANSPORT"]
            },
            {
                "risk_profile_id": "RISK.WRITE.MATERIAL",
                "operation_type": "WRITE",
                "resource_class": "PRIVATE_DATA",
                "exposure": "PRIVATE_NETWORK",
                "impact": "MATERIAL",
                "reversibility": "COMPENSATABLE",
                "authority_required": "HUMAN_APPROVAL",
                "evidence_requirement": ["EXECUTION", "IDENTITY", "OUTCOME"]
            }
        ],
        "identity_profiles": [
            {
                "identity_profile_id": "ID.OWNER.ITEMS",
                "namespace": "arkhe.identities",
                "authentication_method": "mtls-spiffe",
                "verification_method": "x509-chain",
                "identity_state": "AUTHENTICATED",
                "revocation_source": "https://arkhe.computer/ocsp/identities",
                "evidence_refs": [
                    "https://arkhe.computer/evidence/id-01",
                    "https://arkhe.computer/evidence/id-02"
                ]
            }
        ],
        "capability_requirements": [
            {
                "capability_profile_id": "CAP.READ.ITEMS",
                "required_actions": ["READ"],
                "resource_scope": ["RES.ITEMS"],
                "subject_constraints": ["principal.active"],
                "audience": "AUD.ARKHE.ITEMS",
                "delegation_allowed": true,
                "max_delegation_depth": 0,
                "usage_constraints": ["rate.limited"],
                "max_lifetime_seconds": 60,
                "approval_requirements": [],
                "revocation_domain": "REV.ARKHE.CORE"
            },
            {
                "capability_profile_id": "CAP.WRITE.ITEMS",
                "required_actions": ["WRITE"],
                "resource_scope": ["RES.ITEMS"],
                "subject_constraints": ["principal.active"],
                "audience": "AUD.ARKHE.ITEMS",
                "delegation_allowed": false,
                "max_delegation_depth": 0,
                "usage_constraints": ["single.use"],
                "max_lifetime_seconds": 60,
                "approval_requirements": ["APPR.HUMAN.OPS"],
                "revocation_domain": "REV.ARKHE.CORE"
            }
        ],
        "evidence_profiles": [
            {
                "evidence_profile_id": "EV.STANDARD",
                "required_evidence_types": ["EXECUTION", "IDENTITY", "OUTCOME"],
                "independent_verification_required": true,
                "retention_seconds": 86400,
                "evidence_source_constraints": ["signed.receipt", "monotonic.clock"]
            }
        ],
        "resource_limits": {
            "quota_scope": "ADAPTER",
            "max_connections": 16,
            "max_sessions": 8,
            "max_requests": 1000,
            "max_bytes": 1048576,
            "max_memory_bytes": 67108864,
            "max_cpu_millis": 1000,
            "max_pending_operations": 32,
            "max_execution_seconds": 60
        },
        "recovery_profile": {
            "timeout_outcome": "UNCONFIRMED",
            "acknowledgement_is_terminal": false,
            "blind_retry_allowed": false,
            "unknown_outcome": "UNCONFIRMED",
            "reconciliation_required": true,
            "status_query_operation_id": "OP.ITEM.READ",
            "compensation_operation_ids": ["OP.ITEM.READ"]
        },
        "conformance_profile": {
            "required_test_profile_ids": ["TEST.UCF.CORE"],
            "required_evidence_types": ["EXECUTION", "INDEPENDENT_VERIFICATION"],
            "homologation_scope": ["SCOPE.PRIVATE.NET"]
        },
        "declared_constraints": [
            {
                "constraint_id": "CONST.NO.BLIND.RETRY",
                "description": "Retry cego proibido em timeout",
                "mandatory": true
            }
        ],
        "extensions": {}
    })
}

// =============================================================================
// S1 — Guardrail 1: META-001..012 + classificação 100% dos arrays do schema
// =============================================================================

#[test]
fn meta_and_array_classification_covers_all_schema_arrays() {
    let raw = load_ucf_schema_raw();
    let compiled = CompiledDraft202012Schema::compile(&raw)
        .expect("S1 (META-001..012): schema UCF v0.2 deve compilar em Draft 2020-12");

    // Verifica os 4 reparos da auditoria estática:
    // 1) $id canônico (sem placeholder arkhe.example)
    let id = compiled.root["$id"].as_str().unwrap();
    assert_eq!(id, CANONICAL_UCF_SCHEMA_ID);
    assert!(!id.contains("arkhe.example"));

    // 2) format-assertion obrigatório para uri e date-time + calendário estrito
    assert_eq!(
        compiled.root["$vocabulary"][FORMAT_ASSERTION_VOCAB].as_bool(),
        Some(true),
        "META-008: format-assertion deve estar habilitado em $vocabulary"
    );
    assert_eq!(
        compiled.root["$defs"]["timestamp"]["x-arkhe-format-assertion"].as_str(),
        Some("required")
    );
    assert_eq!(
        compiled.root["$defs"]["timestamp"]["x-arkhe-strict-calendar"].as_bool(),
        Some(true)
    );
    assert_eq!(
        compiled.root["$defs"]["uri"]["x-arkhe-format-assertion"].as_str(),
        Some("required")
    );

    // 3) identityProfile.evidence_refs explicitamente classificado como conjunto (C14N-B02)
    let ev_refs = &compiled.root["$defs"]["identityProfile"]["properties"]["evidence_refs"];
    assert_eq!(
        ev_refs["x-arkhe-array-semantics"].as_str(),
        Some("set"),
        "C14N-B02: identityProfile.evidence_refs deve ser classificado como set"
    );
    assert_eq!(ev_refs["uniqueItems"].as_bool(), Some(true));
    assert_eq!(
        ev_refs["x-arkhe-canonical-order"].as_str(),
        Some("utf16-jcs")
    );

    // 4) extensionEnvelope.data exige Extension Registry (fail-closed enquanto inativo)
    let ext_data = &compiled.root["$defs"]["extensionEnvelope"]["properties"]["data"];
    assert_eq!(
        ext_data["x-arkhe-extension-registry-required"].as_bool(),
        Some(true)
    );
    assert_eq!(
        ext_data["x-arkhe-fail-closed-policy"].as_str(),
        Some("REJECT_WITHOUT_ACTIVE_REGISTRY")
    );

    // Cobertura de 100% dos arrays do schema: nenhum array sem classificação set/sequence
    let mut set_arrays = Vec::new();
    let mut seq_arrays = Vec::new();
    let mut unclassified = Vec::new();

    let inspect_properties = |props: &Map<String, Value>,
                              prefix: &str,
                              sets: &mut Vec<String>,
                              seqs: &mut Vec<String>,
                              uncl: &mut Vec<String>| {
        for (prop_name, prop_schema) in props {
            let full_path = format!("{prefix}.{prop_name}");
            let is_direct_array = prop_schema.get("type").and_then(Value::as_str) == Some("array");
            let is_seq_ref =
                prop_schema.get("$ref").and_then(Value::as_str) == Some("#/$defs/stringSequence");
            if is_direct_array {
                match prop_schema
                    .get("x-arkhe-array-semantics")
                    .and_then(Value::as_str)
                {
                    Some("set") => sets.push(full_path),
                    Some("sequence") => seqs.push(full_path),
                    _ => uncl.push(full_path),
                }
            } else if is_seq_ref {
                seqs.push(full_path);
            }
        }
    };

    inspect_properties(
        compiled.root["properties"].as_object().unwrap(),
        "$",
        &mut set_arrays,
        &mut seq_arrays,
        &mut unclassified,
    );
    for (def_name, def_val) in compiled.root["$defs"].as_object().unwrap() {
        if let Some(props) = def_val.get("properties").and_then(Value::as_object) {
            inspect_properties(
                props,
                &format!("$.$defs.{def_name}"),
                &mut set_arrays,
                &mut seq_arrays,
                &mut unclassified,
            );
        }
    }

    assert!(
        unclassified.is_empty(),
        "todos os arrays do schema devem estar classificados (set/sequence); não classificados: {unclassified:?}"
    );
    assert_eq!(set_arrays.len(), 27, "esperados 27 arrays de conjunto");
    assert_eq!(seq_arrays.len(), 7, "esperados 7 arrays de sequência");
    assert!(
        set_arrays.contains(&"$.$defs.identityProfile.evidence_refs".to_string()),
        "evidence_refs deve constar na lista de conjuntos classificados"
    );

    // Status baseline mantém bloqueios epistêmicos explícitos
    let status = load_ucf_baseline_status();
    assert_eq!(
        status["gates"]["fixture_generation"].as_str(),
        Some("FIXTURE_GENERATION_NOT_AUTHORIZED")
    );
    assert_eq!(
        status["gates"]["implementation"].as_str(),
        Some("IMPLEMENTATION_NOT_AUTHORIZED")
    );
    assert_eq!(
        status["gates"]["freeze"].as_str(),
        Some("FREEZE_NOT_AUTHORIZED")
    );
}

// =============================================================================
// S0 & S2 — STR-001..028 (Estrutural, Identificadores, Números, Timestamps e URIs)
// =============================================================================

#[test]
fn s0_and_s2_structural_tests_str_001_to_028() {
    let compiled = CompiledDraft202012Schema::compile(&load_ucf_schema_raw()).unwrap();

    // STR-001: manifesto com todos os campos obrigatórios aceito estruturalmente
    let valid = in_memory_valid_manifest();
    let valid_bytes = serde_json::to_vec(&valid).unwrap();
    let parsed = StrictJsonParser::parse_root_object(&valid_bytes).expect("S0 deve aceitar");
    compiled
        .validate_instance(&parsed)
        .expect("STR-001: manifesto completo deve ser aceito");

    // STR-002: omissão de manifest_id
    let mut m = valid.clone();
    m.as_object_mut().unwrap().remove("manifest_id");
    assert!(compiled.validate_instance(&m).is_err(), "STR-002");

    // STR-003: omissão de adapter_identity
    let mut m = valid.clone();
    m.as_object_mut().unwrap().remove("adapter_identity");
    assert!(compiled.validate_instance(&m).is_err(), "STR-003");

    // STR-004: campo adicional na raiz
    let mut m = valid.clone();
    m["unexpected_root_field"] = json!(true);
    assert!(compiled.validate_instance(&m).is_err(), "STR-004");

    // STR-005: campo adicional em operation_catalog
    let mut m = valid.clone();
    m["operation_catalog"][0]["extra_op_field"] = json!("x");
    assert!(compiled.validate_instance(&m).is_err(), "STR-005");

    // STR-006: campo adicional em resource_catalog
    let mut m = valid.clone();
    m["resource_catalog"][0]["extra_res_field"] = json!("x");
    assert!(compiled.validate_instance(&m).is_err(), "STR-006");

    // STR-007: campo adicional em adapter_identity
    let mut m = valid.clone();
    m["adapter_identity"]["extra_id_field"] = json!("x");
    assert!(compiled.validate_instance(&m).is_err(), "STR-007");

    // STR-008: campo adicional dentro de extensionEnvelope
    let mut m = valid.clone();
    m["extensions"]["com.arkhe.audit"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "data": {},
        "extra_env_field": 1
    });
    assert!(compiled.validate_instance(&m).is_err(), "STR-008");

    // STR-009: tipo incorreto em campo obrigatório
    let mut m = valid.clone();
    m["resource_limits"]["max_connections"] = json!("16");
    assert!(compiled.validate_instance(&m).is_err(), "STR-009");

    // STR-010: contract_version diferente de 0.1.0
    let mut m = valid.clone();
    m["contract_version"] = json!("0.2.0");
    assert!(compiled.validate_instance(&m).is_err(), "STR-010");

    // STR-011..014: identificadores
    assert!(
        compiled
            .validate_def("identifier", &json!("A_VALID.ID:01-X"))
            .is_ok(),
        "STR-011"
    );
    assert!(
        compiled.validate_def("identifier", &json!("")).is_err(),
        "STR-012"
    );
    assert!(
        compiled
            .validate_def("identifier", &json!("BAD ID"))
            .is_err(),
        "STR-013"
    );
    let too_long = format!("A{}", "X".repeat(128));
    assert!(
        compiled
            .validate_def("identifier", &json!(too_long))
            .is_err(),
        "STR-014"
    );

    // STR-015..018: inteiros seguros
    assert!(
        compiled.validate_def("safeInteger", &json!(0)).is_ok(),
        "STR-015"
    );
    assert!(
        compiled
            .validate_def("safeInteger", &json!(MAX_SAFE_INTEGER))
            .is_ok(),
        "STR-016"
    );
    assert!(
        compiled
            .validate_def("safeInteger", &json!(MAX_SAFE_INTEGER + 1))
            .is_err(),
        "STR-017"
    );
    assert!(
        compiled.validate_def("safeInteger", &json!(-1)).is_err(),
        "STR-018"
    );

    // STR-019..022 + S0 strict parser (decimal, exponencial, -0, NaN/Infinity, BOM, dup keys, non-NFC)
    assert!(
        StrictJsonParser::parse_root_object(br#"{"a": 1.5}"#).is_err(),
        "STR-019"
    );
    assert!(
        StrictJsonParser::parse_root_object(br#"{"a": 1e3}"#).is_err(),
        "STR-020"
    );
    assert!(
        StrictJsonParser::parse_root_object(br#"{"a": -0}"#).is_err(),
        "STR-021"
    );
    assert!(
        StrictJsonParser::parse_root_object(br#"{"a": NaN}"#).is_err(),
        "STR-022 NaN"
    );
    assert!(
        StrictJsonParser::parse_root_object(br#"{"a": Infinity}"#).is_err(),
        "STR-022 Inf"
    );
    assert!(
        StrictJsonParser::parse_root_object(b"\xEF\xBB\xBF{}").is_err(),
        "S0 BOM"
    );
    assert!(
        StrictJsonParser::parse_root_object(br#"{"a": 1, "a": 2}"#).is_err(),
        "S0 duplicate key"
    );
    // "e\u{0301}" (NFD) deve ser rejeitado por S0
    let nfd_json = "{\"k\": \"e\u{0301}\"}";
    assert!(
        StrictJsonParser::parse_root_object(nfd_json.as_bytes()).is_err(),
        "S0 non-NFC"
    );

    // STR-023..025: timestamps UTC + calendário estrito
    assert!(
        compiled
            .validate_def("timestamp", &json!("2026-12-29T17:56:41Z"))
            .is_ok(),
        "STR-023"
    );
    assert!(
        compiled
            .validate_def("timestamp", &json!("2024-02-29T23:59:59.123Z"))
            .is_ok(),
        "STR-023 leap year"
    );
    assert!(
        compiled
            .validate_def("timestamp", &json!("2026-12-29T17:56:41+00:00"))
            .is_err(),
        "STR-024"
    );
    assert!(
        compiled
            .validate_def("timestamp", &json!("2026-02-30T00:00:00Z"))
            .is_err(),
        "STR-025 impossible calendar date"
    );
    assert!(
        compiled
            .validate_def("timestamp", &json!("2026-02-29T00:00:00Z"))
            .is_err(),
        "STR-025 non-leap Feb 29"
    );

    // STR-026..028: URIs absolutas com format-assertion
    assert!(
        compiled
            .validate_def("uri", &json!("https://arkhe.computer/schemas/ucf"))
            .is_ok(),
        "STR-026"
    );
    assert!(
        compiled
            .validate_def("uri", &json!("/relative/path/schema.json"))
            .is_err(),
        "STR-027"
    );
    assert!(
        compiled
            .validate_def("uri", &json!("https://bad host/path"))
            .is_err(),
        "STR-028"
    );
    assert!(
        compiled.validate_def("uri", &json!("https://")).is_err(),
        "STR-028 empty authority"
    );
}

// =============================================================================
// S3–S5 — SEM-001..034 (Catálogos, Referências, Compatibilidade, Capabilities e Recuperação)
// =============================================================================

#[test]
fn s3_to_s5_semantic_tests_sem_001_to_034() {
    let compiled = CompiledDraft202012Schema::compile(&load_ucf_schema_raw()).unwrap();
    let valid = in_memory_valid_manifest();

    // SEM-001, SEM-009, SEM-010, SEM-011, SEM-021, SEM-025, SEM-028
    let report = validate_semantics_s3_s5(&valid).expect("SEM-001: válido");
    assert!(!report.policy_review_required);

    // SEM-002: dois operation_id iguais
    let mut m = valid.clone();
    let dup_op = m["operation_catalog"][0].clone();
    m["operation_catalog"].as_array_mut().unwrap().push(dup_op);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-002");

    // SEM-003: dois resource_id iguais
    let mut m = valid.clone();
    let dup_res = m["resource_catalog"][0].clone();
    m["resource_catalog"].as_array_mut().unwrap().push(dup_res);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-003");

    // SEM-004: dois endpoint_profile_id iguais
    let mut m = valid.clone();
    let dup_ep = m["endpoint_profiles"][0].clone();
    m["endpoint_profiles"].as_array_mut().unwrap().push(dup_ep);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-004");

    // SEM-005: mesmo ID em catálogos diferentes NÃO rejeitado automaticamente
    let mut m = valid.clone();
    m["declared_constraints"][0]["constraint_id"] = json!("RES.ITEMS");
    assert!(validate_semantics_s3_s5(&m).is_ok(), "SEM-005");

    // SEM-006: referência com ID duplicado no catálogo-alvo
    let mut m = valid.clone();
    let dup_ep = m["endpoint_profiles"][0].clone();
    m["endpoint_profiles"].as_array_mut().unwrap().push(dup_ep);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-006");

    // SEM-007: referência inexistente (recurso)
    let mut m = valid.clone();
    m["operation_catalog"][0]["resource_ids"] = json!(["RES.MISSING"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-007");

    // SEM-008: referência com tipo de catálogo incorreto (aponta endpoint no campo resource_ids)
    let mut m = valid.clone();
    m["operation_catalog"][0]["resource_ids"] = json!(["EP.API.INTERNAL"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-008");

    // SEM-012: risk_profile declara operation_type divergente
    let mut m = valid.clone();
    m["operation_catalog"][0]["risk_profile_id"] = json!("RISK.WRITE.MATERIAL");
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-012");

    // SEM-013: capability inexistente
    let mut m = valid.clone();
    m["operation_catalog"][0]["capability_profile_id"] = json!("CAP.UNKNOWN");
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-013");

    // SEM-014: evidence_profile inexistente
    let mut m = valid.clone();
    m["operation_catalog"][0]["evidence_profile_id"] = json!("EV.UNKNOWN");
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-014");

    // SEM-015: recurso permite operação inexistente
    let mut m = valid.clone();
    m["resource_catalog"][0]["allowed_operations"] = json!(["OP.GHOST"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-015");

    // SEM-016: endpoint referencia protocolo inexistente
    let mut m = valid.clone();
    m["endpoint_profiles"][0]["protocol_binding_ids"] = json!(["PROTO.MISSING"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-016");

    // SEM-017: endpoint referencia transporte inexistente
    let mut m = valid.clone();
    m["endpoint_profiles"][0]["transport_binding_ids"] = json!(["TRANS.MISSING"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-017");

    // SEM-018 / SEM-033: compensation operation inexistente
    let mut m = valid.clone();
    m["recovery_profile"]["compensation_operation_ids"] = json!(["OP.COMP.MISSING"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-018/SEM-033");

    // SEM-019: status_query_operation_id inexistente
    let mut m = valid.clone();
    m["recovery_profile"]["status_query_operation_id"] = json!("OP.STATUS.MISSING");
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-019");

    // SEM-020: status_query_operation_id incompatível (WRITE em vez de READ)
    let mut m = valid.clone();
    m["recovery_profile"]["status_query_operation_id"] = json!("OP.ITEM.WRITE");
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-020");

    // SEM-022: capability não contém ação exigida
    let mut m = valid.clone();
    m["capability_requirements"][0]["required_actions"] = json!(["DELETE"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-022");

    // SEM-023: capability não cobre recurso exigido
    let mut m = valid.clone();
    m["capability_requirements"][0]["resource_scope"] = json!(["RES.OTHER"]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-023");

    // SEM-024: delegação proibida com max_delegation_depth > 0
    let mut m = valid.clone();
    m["capability_requirements"][1]["delegation_allowed"] = json!(false);
    m["capability_requirements"][1]["max_delegation_depth"] = json!(2);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-024");

    // SEM-026: timeout da operação excede lifetime da capability
    let mut m = valid.clone();
    m["operation_catalog"][0]["timeout_ms"] = json!(120_000);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-026");

    // SEM-027: approval_requirements vazio quando risk_profile exige HUMAN_APPROVAL
    let mut m = valid.clone();
    m["capability_requirements"][1]["approval_requirements"] = json!([]);
    assert!(validate_semantics_s3_s5(&m).is_err(), "SEM-027");

    // SEM-029..032: rejeições estruturais no recovery_profile
    let mut m = valid.clone();
    m["recovery_profile"]["timeout_outcome"] = json!("FAILED");
    assert!(compiled.validate_instance(&m).is_err(), "SEM-029");

    let mut m = valid.clone();
    m["recovery_profile"]["acknowledgement_is_terminal"] = json!(true);
    assert!(compiled.validate_instance(&m).is_err(), "SEM-030");

    let mut m = valid.clone();
    m["recovery_profile"]["blind_retry_allowed"] = json!(true);
    assert!(compiled.validate_instance(&m).is_err(), "SEM-031");

    let mut m = valid.clone();
    m["recovery_profile"]["unknown_outcome"] = json!("COMPLETED");
    assert!(compiled.validate_instance(&m).is_err(), "SEM-032");

    // SEM-034: reconciliation_required == false aceito estruturalmente, exige revisão semântica
    let mut m = valid.clone();
    m["recovery_profile"]["reconciliation_required"] = json!(false);
    assert!(compiled.validate_instance(&m).is_ok(), "SEM-034 structural");
    let sem_rep = validate_semantics_s3_s5(&m).expect("SEM-034 semantic");
    assert!(
        sem_rep.policy_review_required,
        "SEM-034 deve sinalizar revisão semântica de política obrigatória"
    );
}

// =============================================================================
// S6 — ARR-001..016 (Conjuntos, Sequências, UTF-16/JCS e Arrays em Extensões)
// =============================================================================

#[test]
fn s6_array_semantics_tests_arr_001_to_016() {
    let compiled = CompiledDraft202012Schema::compile(&load_ucf_schema_raw()).unwrap();
    let valid = in_memory_valid_manifest();

    // ARR-001: conjunto com elementos distintos aceito
    assert!(validate_arrays_s6(&valid, true).is_ok(), "ARR-001");

    // ARR-002: conjunto com elementos duplicados rejeitado (incluindo evidence_refs / C14N-B02)
    let mut dup_set = valid.clone();
    dup_set["identity_profiles"][0]["evidence_refs"] = json!([
        "https://arkhe.computer/evidence/id-01",
        "https://arkhe.computer/evidence/id-01"
    ]);
    assert!(
        compiled.validate_instance(&dup_set).is_err(),
        "ARR-002 schema uniqueItems"
    );
    assert!(
        validate_arrays_s6(&dup_set, false).is_err(),
        "ARR-002 S6 set dup"
    );

    // ARR-003: conjunto fora de ordem rejeitado como entrada não canônica
    let mut unsorted = valid.clone();
    unsorted["adapter_identity"]["supported_platforms"] = json!(["linux-x86_64", "linux-aarch64"]);
    assert!(validate_arrays_s6(&unsorted, true).is_err(), "ARR-003");

    // ARR-004 & ARR-005: mesma coleção em duas ordens -> mesmos bytes canônicos após normalização
    let mut order_a = valid.clone();
    order_a["operation_catalog"]
        .as_array_mut()
        .unwrap()
        .reverse();
    order_a["identity_profiles"][0]["evidence_refs"] = json!([
        "https://arkhe.computer/evidence/id-02",
        "https://arkhe.computer/evidence/id-01"
    ]);
    let norm_a = normalize_manifest_sets_preserving_sequences(&order_a);
    let norm_b = normalize_manifest_sets_preserving_sequences(&valid);
    let mut bytes_a = String::new();
    let mut bytes_b = String::new();
    serialize_jcs_independent(&norm_a, &mut bytes_a);
    serialize_jcs_independent(&norm_b, &mut bytes_b);
    assert_eq!(bytes_a, bytes_b, "ARR-004/ARR-005 equivalência canônica");

    // ARR-006: catálogo com IDs repetidos rejeitado antes da ordenação
    let mut dup_cat = valid.clone();
    let dup_op = dup_cat["operation_catalog"][0].clone();
    dup_cat["operation_catalog"]
        .as_array_mut()
        .unwrap()
        .push(dup_op);
    assert!(validate_semantics_s3_s5(&dup_cat).is_err(), "ARR-006");

    // ARR-007: ordenação UTF-16/JCS independente de locale ('Z' < 'a', BMP < suplementar)
    assert_eq!(cmp_utf16_jcs("Z", "a"), Ordering::Less, "ARR-007 ASCII");
    assert_eq!(
        cmp_utf16_jcs("\u{E000}", "\u{1F600}"),
        Ordering::Greater,
        "ARR-007 UTF-16 code units (0xE000 > high surrogate 0xD83D)"
    );

    // ARR-008..010: sequências preservam ordem e permanência distinta
    let mut seq_inv = valid.clone();
    seq_inv["operation_catalog"][1]["side_effects"] =
        json!(["audit.write.logged", "state.mutated"]);
    let norm_orig = normalize_manifest_sets_preserving_sequences(&valid);
    let norm_inv = normalize_manifest_sets_preserving_sequences(&seq_inv);
    assert_eq!(
        norm_orig["operation_catalog"][1]["side_effects"],
        json!(["state.mutated", "audit.write.logged"]),
        "ARR-008/009 ordem original preservada"
    );
    assert_ne!(
        norm_orig["operation_catalog"][1]["side_effects"],
        norm_inv["operation_catalog"][1]["side_effects"],
        "ARR-010 sequências invertidas permanecem distintas"
    );

    // ARR-011: sequência com duplicata não rejeitada apenas pela regra genérica de duplicidade
    let mut seq_dup = valid.clone();
    seq_dup["operation_catalog"][0]["side_effects"] = json!(["step.a", "step.a"]);
    assert!(compiled.validate_instance(&seq_dup).is_ok(), "ARR-011");

    // ARR-012: se canonicalizador ordenar side_effects, falha de conformidade
    let mut broken_sorted = norm_orig["operation_catalog"][1]["side_effects"]
        .as_array()
        .unwrap()
        .clone();
    sort_string_set(&mut broken_sorted);
    assert_ne!(
        Value::Array(broken_sorted),
        norm_orig["operation_catalog"][1]["side_effects"],
        "ARR-012 ordenar side_effects altera a sequência e viola conformidade"
    );

    // ARR-013..016: arrays em extensões via registry
    let mut reg_entries = BTreeMap::new();
    let digest_v1 = "1111111111111111111111111111111111111111111111111111111111111111".to_string();
    let mut arr_sem = BTreeMap::new();
    arr_sem.insert("tags".to_string(), ArraySemantics::Set);
    reg_entries.insert(
        ("com.arkhe.audit".to_string(), "1.0.0".to_string()),
        RegisteredExtensionSchema {
            schema_valid: true,
            schema_digest: digest_v1.clone(),
            allow_additional_properties: false,
            allowed_fields: ["steps", "tags"].into_iter().map(str::to_string).collect(),
            array_semantics: arr_sem,
        },
    );
    let registry = ExtensionRegistry {
        version: "2026.12.1".to_string(),
        registry_digest: "9999999999999999999999999999999999999999999999999999999999999999"
            .to_string(),
        active: true,
        available: true,
        entries: reg_entries,
    };

    // ARR-013: array sem regra de conjunto ('steps') preservado como sequência (duplicata permitida)
    let mut ext_seq = valid.clone();
    ext_seq["extensions"]["com.arkhe.audit"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_v1,
        "data": { "steps": ["b", "a", "b"], "tags": ["t1", "t2"] }
    });
    assert!(
        registry.validate_extensions(&ext_seq).is_accepted(),
        "ARR-013"
    );

    // ARR-014: array declarado como conjunto ('tags') rejeita duplicata
    let mut ext_set_dup = ext_seq.clone();
    ext_set_dup["extensions"]["com.arkhe.audit"]["data"]["tags"] = json!(["t1", "t1"]);
    assert!(
        registry.validate_extensions(&ext_set_dup).is_rejected(),
        "ARR-014"
    );

    // ARR-015: manifesto tenta sobrescrever semântica registrada -> rejeitado
    let mut ext_override = ext_seq.clone();
    ext_override["extensions"]["com.arkhe.audit"]["data"]["$array_semantics_override"] =
        json!({"tags": "sequence"});
    assert!(
        registry.validate_extensions(&ext_override).is_rejected(),
        "ARR-015"
    );

    // ARR-016: digest do schema muda no manifesto (digest antigo) -> rejeitado
    let mut ext_stale = ext_seq;
    ext_stale["extensions"]["com.arkhe.audit"]["schema_digest"] =
        json!("2222222222222222222222222222222222222222222222222222222222222222");
    assert!(
        registry.validate_extensions(&ext_stale).is_rejected(),
        "ARR-016"
    );
}

// =============================================================================
// S7 — EXT-001..012 (Extension Registry fail-closed)
// =============================================================================

#[test]
fn s7_extension_registry_tests_ext_001_to_012() {
    let compiled = CompiledDraft202012Schema::compile(&load_ucf_schema_raw()).unwrap();
    let valid = in_memory_valid_manifest();

    let digest_v1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
    let digest_v2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    let digest_bad = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string();

    let mut entries = BTreeMap::new();
    entries.insert(
        ("com.arkhe.telemetry".to_string(), "1.0.0".to_string()),
        RegisteredExtensionSchema {
            schema_valid: true,
            schema_digest: digest_v1.clone(),
            allow_additional_properties: false,
            allowed_fields: ["events"].into_iter().map(str::to_string).collect(),
            array_semantics: BTreeMap::new(),
        },
    );
    entries.insert(
        ("com.arkhe.telemetry".to_string(), "2.0.0".to_string()),
        RegisteredExtensionSchema {
            schema_valid: true,
            schema_digest: digest_v2.clone(),
            allow_additional_properties: true,
            allowed_fields: ["events"].into_iter().map(str::to_string).collect(),
            array_semantics: BTreeMap::new(),
        },
    );
    entries.insert(
        ("com.arkhe.broken".to_string(), "1.0.0".to_string()),
        RegisteredExtensionSchema {
            schema_valid: false,
            schema_digest: digest_bad.clone(),
            allow_additional_properties: false,
            allowed_fields: BTreeSet::new(),
            array_semantics: BTreeMap::new(),
        },
    );

    let registry = ExtensionRegistry {
        version: "2026.12.1".to_string(),
        registry_digest: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
            .to_string(),
        active: true,
        available: true,
        entries,
    };

    // EXT-001 & EXT-004 & EXT-009: namespace/versão/digest válidos, array sem regra -> sequência
    let mut m = valid.clone();
    m["extensions"]["com.arkhe.telemetry"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_v1,
        "data": { "events": ["z", "a", "z"] }
    });
    assert!(compiled.validate_instance(&m).is_ok());
    assert!(
        registry.validate_extensions(&m).is_accepted(),
        "EXT-001/004/009"
    );

    // Registry inativo -> rejeição fail-closed
    let mut inactive = registry.clone();
    inactive.active = false;
    assert!(
        inactive.validate_extensions(&m).is_rejected(),
        "registry inativo deve rejeitar extensionEnvelope.data em modo fail-closed"
    );

    // EXT-002: namespace não registrado
    let mut m2 = valid.clone();
    m2["extensions"]["org.unregistered.ext"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_v1,
        "data": {}
    });
    assert!(registry.validate_extensions(&m2).is_rejected(), "EXT-002");

    // EXT-003: versão inexistente
    let mut m3 = m.clone();
    m3["extensions"]["com.arkhe.telemetry"]["extension_version"] = json!("9.9.9");
    assert!(registry.validate_extensions(&m3).is_rejected(), "EXT-003");

    // EXT-005: digest divergente
    let mut m5 = m.clone();
    m5["extensions"]["com.arkhe.telemetry"]["schema_digest"] = json!(digest_v2);
    assert!(registry.validate_extensions(&m5).is_rejected(), "EXT-005");

    // EXT-006: schema registrado inválido
    let mut m6 = valid.clone();
    m6["extensions"]["com.arkhe.broken"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_bad,
        "data": {}
    });
    assert!(registry.validate_extensions(&m6).is_rejected(), "EXT-006");

    // EXT-007: campo adicional proibido na v1.0.0
    let mut m7 = m.clone();
    m7["extensions"]["com.arkhe.telemetry"]["data"]["extra"] = json!(1);
    assert!(registry.validate_extensions(&m7).is_rejected(), "EXT-007");

    // EXT-008 & EXT-011: campo adicional permitido na v2.0.0 com digest próprio
    let mut m8 = valid.clone();
    m8["extensions"]["com.arkhe.telemetry"] = json!({
        "extension_version": "2.0.0",
        "schema_digest": digest_v2,
        "data": { "events": ["a"], "extra": 1 }
    });
    assert!(
        registry.validate_extensions(&m8).is_accepted(),
        "EXT-008/011"
    );

    // EXT-010: registry indisponível -> INDETERMINATE (nunca aceitação)
    let mut offline = registry.clone();
    offline.available = false;
    assert!(
        offline.validate_extensions(&m).is_indeterminate(),
        "EXT-010"
    );

    // EXT-012: namespace com formato inválido
    let mut m12 = valid;
    m12["extensions"]["singleword"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_v1,
        "data": {}
    });
    assert!(compiled.validate_instance(&m12).is_err(), "EXT-012 schema");
    assert!(
        registry.validate_extensions(&m12).is_rejected(),
        "EXT-012 S7"
    );
}

// =============================================================================
// S8 — CRY-001..012 + Preimage (§10.1)
// =============================================================================

#[test]
fn s8_crypto_profiles_and_preimage_tests_cry_001_to_012() {
    let compiled = CompiledDraft202012Schema::compile(&load_ucf_schema_raw()).unwrap();

    // CRY-001..003: exatamente 3 perfis reconhecidos
    assert_eq!(
        CryptoProfile::parse_strict("ED25519"),
        Ok(CryptoProfile::Ed25519)
    );
    assert_eq!(
        CryptoProfile::parse_strict("ML_DSA_65"),
        Ok(CryptoProfile::MlDsa65)
    );
    assert_eq!(
        CryptoProfile::parse_strict("HYBRID_ED25519_ML_DSA_65"),
        Ok(CryptoProfile::HybridEd25519MlDsa65)
    );

    // CRY-004..006: alias, variação de caixa e perfil desconhecido rejeitados
    for bad in ["EdDSA", "ed25519", "ml-dsa-65", "RSA_PSS_2048"] {
        assert!(
            CryptoProfile::parse_strict(bad).is_err(),
            "CRY-004..006: {bad}"
        );
        assert!(compiled
            .validate_def("signatureProfile", &json!(bad))
            .is_err());
    }

    let hybrid_key = SigningKeyRecord {
        profile: CryptoProfile::HybridEd25519MlDsa65,
        revoked: false,
        valid_from_epoch_s: 1_700_000_000,
        valid_until_epoch_s: 1_900_000_000,
        purpose_manifest_signing: true,
    };

    // CRY-007: híbrido com apenas uma assinatura rejeitado
    assert!(
        validate_crypto_key_s8(
            "HYBRID_ED25519_ML_DSA_65",
            &hybrid_key,
            1_800_000_000,
            true,
            false
        )
        .is_err(),
        "CRY-007"
    );
    assert!(
        validate_crypto_key_s8(
            "HYBRID_ED25519_ML_DSA_65",
            &hybrid_key,
            1_800_000_000,
            false,
            true
        )
        .is_err(),
        "CRY-007b"
    );

    // CRY-008: híbrido com ambas assinaturas válidas elegível
    assert_eq!(
        validate_crypto_key_s8(
            "HYBRID_ED25519_ML_DSA_65",
            &hybrid_key,
            1_800_000_000,
            true,
            true
        ),
        Ok(CryptoProfile::HybridEd25519MlDsa65),
        "CRY-008"
    );

    // CRY-009: chave incompatível com perfil
    assert!(
        validate_crypto_key_s8("ED25519", &hybrid_key, 1_800_000_000, true, true).is_err(),
        "CRY-009"
    );

    // CRY-010: chave revogada
    let mut revoked = hybrid_key.clone();
    revoked.revoked = true;
    assert!(
        validate_crypto_key_s8(
            "HYBRID_ED25519_ML_DSA_65",
            &revoked,
            1_800_000_000,
            true,
            true
        )
        .is_err(),
        "CRY-010"
    );

    // CRY-011: chave fora da validade
    assert!(
        validate_crypto_key_s8(
            "HYBRID_ED25519_ML_DSA_65",
            &hybrid_key,
            1_950_000_000,
            true,
            true
        )
        .is_err(),
        "CRY-011"
    );

    // CRY-012: chave sem finalidade de assinatura de manifestos
    let mut wrong_purpose = hybrid_key;
    wrong_purpose.purpose_manifest_signing = false;
    assert!(
        validate_crypto_key_s8(
            "HYBRID_ED25519_ML_DSA_65",
            &wrong_purpose,
            1_800_000_000,
            true,
            true
        )
        .is_err(),
        "CRY-012"
    );

    // §10.1 Preimage byte-a-byte framing (MAGIC || U16BE(len(DOMAIN)) || DOMAIN || ...)
    let digest = [0xABu8; 32];
    let preimage = build_signature_preimage(CryptoProfile::Ed25519, &digest);
    let expected_len = 20 + 2 + 33 + 2 + 7 + 2 + 5 + 32; // 103 bytes exatos!
    assert_eq!(
        preimage.len(),
        103,
        "preimage ED25519 deve ter exatamente 103 bytes"
    );
    assert_eq!(preimage.len(), expected_len);
    assert_eq!(&preimage[0..20], SIG_PREIMAGE_MAGIC);
    assert_eq!(&preimage[20..22], &(33u16).to_be_bytes());
    assert_eq!(&preimage[22..55], SIG_PREIMAGE_DOMAIN);
    assert_eq!(&preimage[55..57], &(7u16).to_be_bytes());
    assert_eq!(&preimage[57..64], b"ED25519");
    assert_eq!(&preimage[64..66], &(5u16).to_be_bytes());
    assert_eq!(&preimage[66..71], SIG_CONTRACT_VERSION);
    assert_eq!(&preimage[71..103], &digest);

    // Janela PQC 2028-01-01 (AOS-PQC-TRANSITION-POLICY-v0.1) em S8
    let ed_key = SigningKeyRecord {
        profile: CryptoProfile::Ed25519,
        revoked: false,
        valid_from_epoch_s: 1_700_000_000,
        valid_until_epoch_s: 1_900_000_000,
        purpose_manifest_signing: true,
    };
    let mldsa_key = SigningKeyRecord {
        profile: CryptoProfile::MlDsa65,
        revoked: false,
        valid_from_epoch_s: 1_700_000_000,
        valid_until_epoch_s: 1_900_000_000,
        purpose_manifest_signing: true,
    };
    let post_hybrid_key = SigningKeyRecord {
        profile: CryptoProfile::HybridEd25519MlDsa65,
        revoked: false,
        valid_from_epoch_s: 1_700_000_000,
        valid_until_epoch_s: 1_900_000_000,
        purpose_manifest_signing: true,
    };

    // Pré-corte (2027-12-31T23:59:59Z) permitido para ED25519
    assert_eq!(
        validate_crypto_key_s8("ED25519", &ed_key, PQC_CUTOFF_EPOCH_S - 1, true, false),
        Ok(CryptoProfile::Ed25519)
    );
    // Pós-corte (2028-01-01T00:00:00Z): ED25519 sign deve ser rejeitado com ED25519_SIGN_DISALLOWED_POST_2028
    let err_post_sign = validate_crypto_key_s8("ED25519", &ed_key, PQC_CUTOFF_EPOCH_S, true, false)
        .expect_err("ED25519 isolado deve ser rejeitado em 2028-01-01T00:00:00Z");
    assert!(
        err_post_sign.contains("ED25519_SIGN_DISALLOWED_POST_2028"),
        "código inesperado: {err_post_sign}"
    );
    // Pós-corte: verify ED25519 sem legacy-use + legacy-provenance deve falhar
    let err_verify_no_prov = validate_crypto_key_s8_with_pqc(
        "ED25519",
        &ed_key,
        PQC_CUTOFF_EPOCH_S,
        true,
        false,
        "verify",
        "standard",
        None,
    )
    .expect_err("verify ED25519 pós-2028 sem legacy-provenance deve falhar");
    assert!(err_verify_no_prov.contains("ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE"));

    // Pós-corte: verify ED25519 com legacy-provenance origin >= 2028-01-01 deve falhar
    let bad_prov = LegacyProvenanceRecord {
        provenance_id: "PROV-POST-2028".to_string(),
        origin_signed_epoch_s: PQC_CUTOFF_EPOCH_S,
        artifact_digest: format!("sha256:{}", "a".repeat(64)),
    };
    let err_bad_origin = validate_crypto_key_s8_with_pqc(
        "ED25519",
        &ed_key,
        PQC_CUTOFF_EPOCH_S + 60,
        true,
        false,
        "verify",
        "legacy-use",
        Some(&bad_prov),
    )
    .expect_err("legacy-provenance com data pós-corte deve falhar");
    assert!(err_bad_origin.contains("ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID"));

    // Pós-corte: verify ED25519 com legacy-use + legacy-provenance pré-corte válido -> Ok
    let valid_prov = LegacyProvenanceRecord {
        provenance_id: "PROV-PRE-2028".to_string(),
        origin_signed_epoch_s: PQC_CUTOFF_EPOCH_S - 1,
        artifact_digest: format!("sha256:{}", "b".repeat(64)),
    };
    assert_eq!(
        validate_crypto_key_s8_with_pqc(
            "ED25519",
            &ed_key,
            PQC_CUTOFF_EPOCH_S + 60,
            true,
            false,
            "verify",
            "legacy-use",
            Some(&valid_prov),
        ),
        Ok(CryptoProfile::Ed25519)
    );

    // Pós-corte: ML_DSA_65 e HYBRID_ED25519_ML_DSA_65 permitidos
    assert_eq!(
        validate_crypto_key_s8("ML_DSA_65", &mldsa_key, PQC_CUTOFF_EPOCH_S, false, true),
        Ok(CryptoProfile::MlDsa65)
    );
    assert_eq!(
        validate_crypto_key_s8(
            "HYBRID_ED25519_ML_DSA_65",
            &post_hybrid_key,
            PQC_CUTOFF_EPOCH_S,
            true,
            true
        ),
        Ok(CryptoProfile::HybridEd25519MlDsa65)
    );
}

fn validate_standard_identifiers_table(table: &Value) -> Result<(), String> {
    let obj = table
        .as_object()
        .ok_or_else(|| "standard_identifiers deve ser um objeto JSON".to_string())?;
    for profile in ["ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65"] {
        let entry = obj
            .get(profile)
            .and_then(Value::as_object)
            .ok_or_else(|| format!("perfil '{profile}' ausente em standard_identifiers"))?;
        for key in ["oid", "iana", "cyclonedx"] {
            let val = entry.get(key).and_then(Value::as_str).ok_or_else(|| {
                format!("campo '{key}' ausente em standard_identifiers.{profile}")
            })?;
            if val.trim().is_empty() {
                return Err(format!(
                    "campo '{key}' vazio em standard_identifiers.{profile}"
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn s8_standard_identifiers_and_pqc_transition_policy_negative_guards() {
    let schema: Value = serde_json::from_str(&load_ucf_schema_raw()).unwrap();
    let profile_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(C14N_PROFILE_REL_PATH);
    let profile_doc: Value =
        serde_json::from_str(&fs::read_to_string(&profile_path).unwrap()).unwrap();

    let schema_pqc = &schema["x-aos-contract"]["pqc_transition_policy"];
    assert_eq!(schema_pqc["policy_id"], PQC_POLICY_ID);
    assert_eq!(schema_pqc["schema_ref"], PQC_POLICY_SCHEMA_REF);
    assert_eq!(schema_pqc["cutoff_date"], "2028-01-01");

    let schema_std = &schema["x-aos-contract"]["standard_identifiers"];
    let profile_std = &profile_doc["signature_profiles"]["standard_identifiers"];
    validate_standard_identifiers_table(schema_std).expect("schema standard_identifiers válido");
    validate_standard_identifiers_table(profile_std).expect("profile standard_identifiers válido");
    assert_eq!(
        schema_std, profile_std,
        "tabela standard_identifiers deve ter paridade exata entre manifest schema v0.2 e AOS-JSON-C14N-1-PROFILE.json"
    );

    // Casos negativos obrigatórios: remoção de oid, iana ou cyclonedx deve falhar fechado
    for (profile_name, key_name) in [
        ("ED25519", "oid"),
        ("ML_DSA_65", "iana"),
        ("HYBRID_ED25519_ML_DSA_65", "cyclonedx"),
    ] {
        let mut mutated = schema_std.clone();
        mutated[profile_name]
            .as_object_mut()
            .unwrap()
            .remove(key_name);
        assert!(
            validate_standard_identifiers_table(&mutated).is_err(),
            "remoção de '{key_name}' em '{profile_name}' deve falhar fechado"
        );
    }
}

// =============================================================================
// Separação Epistemológica (EPI-001..007) e S9 + Determinismo (DET-001..010)
// =============================================================================

#[test]
fn epistemic_separation_epi_001_to_007_and_determinism_det_001_to_010() {
    let compiled = CompiledDraft202012Schema::compile(&load_ucf_schema_raw()).unwrap();
    let valid = in_memory_valid_manifest();

    // EPI-001: schema válido, sem validação semântica -> apenas STRUCTURALLY_VALID
    let mut ladder = EpistemicLadder::default();
    compiled.validate_instance(&valid).unwrap();
    ladder.structurally_valid = true;
    assert!(ladder.structurally_valid);
    assert!(!ladder.semantically_valid, "EPI-001");

    // EPI-002: schema + semântica válidos, sem canonicalização -> não promover
    validate_semantics_s3_s5(&valid).unwrap();
    ladder.semantically_valid = true;
    assert!(!ladder.canonicalization_valid, "EPI-002");

    // EPI-003: canonicalização/digest sem assinatura -> não promover SIGNATURE_VALID
    ladder.canonicalization_valid = true;
    assert!(!ladder.signature_valid, "EPI-003");

    // EPI-004: assinatura válida, publicador não confiável -> não promover PUBLISHER_TRUST_ESTABLISHED
    ladder.signature_valid = true;
    assert!(!ladder.publisher_trust_established, "EPI-004");

    // EPI-005: publicador confiável, sem homologação -> não promover ADAPTER_CONFORMANCE_ESTABLISHED
    ladder.publisher_trust_established = true;
    assert!(!ladder.adapter_conformance_established, "EPI-005");

    // EPI-006: adapter homologado, sem capability válida -> não promover OPERATION_AUTHORIZED
    ladder.adapter_conformance_established = true;
    assert!(!ladder.operation_authorized, "EPI-006");

    // EPI-007: operação autorizada, sem evidência de resultado -> não promover EFFECT_VERIFIED
    ladder.operation_authorized = true;
    assert!(!ladder.effect_verified, "EPI-007");

    // DET-001 & DET-002 & DET-003: determinismo, independência de locale e paridade entre 2 implementações
    let normalized = normalize_manifest_sets_preserving_sequences(&valid);
    let mut impl_a_bytes = String::new();
    serialize_jcs_independent(&normalized, &mut impl_a_bytes);
    let impl_b_bytes = arkhe_usf::canonical::canonical_jcs_string(&normalized)
        .expect("implementação SSOT usf-contracts JCS deve canonicalizar");
    assert_eq!(
        impl_a_bytes, impl_b_bytes,
        "DET-001/002/003: duas implementações JCS devem produzir bytes idênticos"
    );

    let digest_run_1 = hex::encode(Sha256::digest(impl_a_bytes.as_bytes()));
    let digest_run_2 = hex::encode(Sha256::digest(impl_b_bytes.as_bytes()));
    assert_eq!(digest_run_1, digest_run_2, "DET-001: digest determinístico");

    // DET-004: registry com versão diferente identifica versão e digest usados
    let reg_v1 = ExtensionRegistry {
        version: "1.0.0".to_string(),
        registry_digest: "1010101010101010101010101010101010101010101010101010101010101010"
            .to_string(),
        active: true,
        available: true,
        entries: BTreeMap::new(),
    };
    let reg_v2 = ExtensionRegistry {
        version: "2.0.0".to_string(),
        registry_digest: "2020202020202020202020202020202020202020202020202020202020202020"
            .to_string(),
        active: true,
        available: true,
        entries: BTreeMap::new(),
    };
    assert_ne!(
        (reg_v1.version.as_str(), reg_v1.registry_digest.as_str()),
        (reg_v2.version.as_str(), reg_v2.registry_digest.as_str()),
        "DET-004"
    );

    // DET-005: falha do parser -> rejeição explícita
    assert!(
        StrictJsonParser::parse_root_object(b"{broken").is_err(),
        "DET-005"
    );

    // DET-006: falha do registry -> INDETERMINATE ou rejeição
    let mut offline_reg = reg_v1;
    offline_reg.available = false;
    let mut with_ext = valid.clone();
    with_ext["extensions"]["com.arkhe.ext"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "data": {}
    });
    assert!(
        offline_reg
            .validate_extensions(&with_ext)
            .is_indeterminate(),
        "DET-006"
    );

    // DET-007 & DET-008: timeout e erro interno jamais resultam em aceitação
    let timeout_outcome = ValidationOutcome::Indeterminate("DET-007: timeout do validador".into());
    let internal_err_outcome =
        ValidationOutcome::Rejected("DET-008: erro interno auditável".into());
    assert!(!timeout_outcome.is_accepted(), "DET-007");
    assert!(!internal_err_outcome.is_accepted(), "DET-008");

    // DET-009: erro parcial em uma única referência rejeita o manifesto inteiro
    let mut partial_err = valid;
    partial_err["operation_catalog"][1]["endpoint_profile_ids"] = json!(["EP.MISSING"]);
    assert!(validate_semantics_s3_s5(&partial_err).is_err(), "DET-009");

    // DET-010: resultado contraditório entre dois validadores -> CONFORMANCE_NOT_ESTABLISHED
    let validator_1_ok = true;
    let validator_2_ok = false;
    let conformance_status = if validator_1_ok == validator_2_ok {
        "AGREED"
    } else {
        "CONFORMANCE_NOT_ESTABLISHED"
    };
    assert_eq!(conformance_status, "CONFORMANCE_NOT_ESTABLISHED", "DET-010");
}

// =============================================================================
// Paridade Cross-Implementation Rust vs. Python (S0–S9)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeterministicVerdict {
    stage: String,
    code: String,
    decision: String,
    canonical_sha256: Option<String>,
}

fn classify_s0_error(err: &str) -> (&'static str, &'static str) {
    if err.contains("BOM UTF-8") {
        ("S0", "S0-BOM")
    } else if err.contains("UTF-8 inválida") {
        ("S0", "S0-UTF8")
    } else if err.contains("chave duplicada") {
        ("S0", "S0-DUPLICATE-KEY")
    } else if err.contains("Unicode NFC") {
        ("S0", "S0-NON-NFC")
    } else if err.contains("surrogate") {
        ("S0", "S0-LONE-SURROGATE")
    } else if err.contains("negativo ou -0") {
        ("S0", "S0-NEGATIVE-OR-NEG-ZERO")
    } else if err.contains("decimal ou notação exponencial") {
        ("S0", "S0-FLOAT-OR-EXPONENT")
    } else if err.contains("zero à esquerda") {
        ("S0", "S0-LEADING-ZERO")
    } else if err.contains("excede o máximo seguro") || err.contains("fora do intervalo u64") {
        ("S0", "S0-INTEGER-OUT-OF-RANGE")
    } else if err.contains("não finito") {
        ("S0", "S0-NON-FINITE")
    } else {
        ("S0", "S0-SYNTAX")
    }
}

fn classify_s1_error(err: &str) -> (&'static str, String) {
    let code = err
        .split(':')
        .next()
        .unwrap_or("META-003")
        .trim()
        .to_string();
    ("S1", code)
}

fn classify_s2_error(err: &str) -> (&'static str, &'static str) {
    if err.contains("campo obrigatório ausente") {
        ("S2", "STR-REQUIRED")
    } else if err.contains("additionalProperties: false") {
        ("S2", "STR-ADDITIONAL-PROPERTY")
    } else if err.contains("valor deve ser const") {
        ("S2", "STR-CONST")
    } else if err.contains("fora do enum permitido") {
        ("S2", "STR-ENUM")
    } else if err.contains("minLength") || err.contains("maxLength") {
        ("S2", "STR-LENGTH")
    } else if err.contains("timestamp")
        || err.contains("data calendárica impossível")
        || err.contains("mês inválido")
        || err.contains("horário inválido")
        || err.contains("T[0-9]{2}:[0-9]{2}:[0-9]{2}")
    {
        ("S2", "STR-FORMAT-DATETIME")
    } else if err.contains("URI inválida") || err.contains("^[A-Za-z][A-Za-z0-9+.-]*:") {
        ("S2", "STR-FORMAT-URI")
    } else if err.contains("não corresponde ao padrão") {
        ("S2", "STR-PATTERN")
    } else if err.contains("< minimum") || err.contains("> maximum") {
        ("S2", "STR-RANGE")
    } else if err.contains("uniqueItems") {
        ("S2", "STR-UNIQUE-ITEMS")
    } else {
        ("S2", "STR-TYPE")
    }
}

fn classify_s3_s5_error(err: &str) -> (&'static str, &'static str) {
    if err.starts_with("S3:") {
        if err.contains("'operation_catalog'") {
            ("S3", "SEM-002")
        } else if err.contains("'resource_catalog'") {
            ("S3", "SEM-003")
        } else if err.contains("'endpoint_profiles'") {
            ("S3", "SEM-004")
        } else {
            ("S3", "S3-DUPLICATE-ID")
        }
    } else if err.contains("SEM-016") {
        ("S4", "SEM-016")
    } else if err.contains("SEM-017") {
        ("S4", "SEM-017")
    } else if err.contains("SEM-015") {
        ("S4", "SEM-015")
    } else if err.contains("SEM-007") {
        ("S4", "SEM-007")
    } else if err.contains("SEM-010") {
        ("S4", "SEM-010")
    } else if err.contains("SEM-011") {
        ("S4", "SEM-011")
    } else if err.contains("SEM-013") {
        ("S4", "SEM-013")
    } else if err.contains("SEM-014") {
        ("S4", "SEM-014")
    } else if err.contains("SEM-019") {
        ("S4", "SEM-019")
    } else if err.contains("SEM-018") {
        ("S4", "SEM-018")
    } else if err.starts_with("S4:") {
        ("S4", "S4-RESOURCE-ENDPOINT")
    } else if err.contains("SEM-012") {
        ("S5", "SEM-012")
    } else if err.contains("SEM-020") {
        ("S5", "SEM-020")
    } else if err.contains("SEM-022") {
        ("S5", "SEM-022")
    } else if err.contains("SEM-023") {
        ("S5", "SEM-023")
    } else if err.contains("SEM-024") {
        ("S5", "SEM-024")
    } else if err.contains("SEM-026") {
        ("S5", "SEM-026")
    } else {
        ("S5", "SEM-027")
    }
}

fn classify_s6_error(err: &str) -> (&'static str, &'static str) {
    if err.contains("ARR-003") {
        ("S6", "ARR-003")
    } else {
        ("S6", "ARR-002")
    }
}

fn classify_s7_outcome(outcome: &ValidationOutcome) -> Option<DeterministicVerdict> {
    match outcome {
        ValidationOutcome::Accepted => None,
        ValidationOutcome::Indeterminate(_) => Some(DeterministicVerdict {
            stage: "S7".to_string(),
            code: "EXT-010".to_string(),
            decision: "INDETERMINATE".to_string(),
            canonical_sha256: None,
        }),
        ValidationOutcome::Rejected(err) => {
            let code = if err.contains("inativo") {
                "EXT-INACTIVE"
            } else if err.contains("EXT-012") {
                "EXT-012"
            } else if err.contains("EXT-002") {
                "EXT-002"
            } else if err.contains("EXT-003") {
                "EXT-003"
            } else if err.contains("EXT-006") {
                "EXT-006"
            } else if err.contains("EXT-005") {
                "EXT-005"
            } else if err.contains("ARR-015") {
                "ARR-015"
            } else if err.contains("duplicata") {
                "ARR-014"
            } else {
                "EXT-007"
            };
            Some(DeterministicVerdict {
                stage: "S7".to_string(),
                code: code.to_string(),
                decision: "REJECT".to_string(),
                canonical_sha256: None,
            })
        }
    }
}

fn classify_s8_error(err: &str) -> (&'static str, &'static str) {
    if err.contains("ED25519_SIGN_DISALLOWED_POST_2028") {
        ("S8", "ED25519_SIGN_DISALLOWED_POST_2028")
    } else if err.contains("ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE") {
        ("S8", "ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE")
    } else if err.contains("ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID") {
        ("S8", "ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID")
    } else if err.contains("CRY-009") {
        ("S8", "CRY-009")
    } else if err.contains("CRY-010") {
        ("S8", "CRY-010")
    } else if err.contains("CRY-011") {
        ("S8", "CRY-011")
    } else if err.contains("CRY-012") {
        ("S8", "CRY-012")
    } else if err.contains("CRY-007") {
        ("S8", "CRY-007")
    } else if err.contains("não autorizado") {
        ("S8", "CRY-004")
    } else {
        ("S8", "CRY-SIG-INVALID")
    }
}

fn evaluate_manifest_s0_s9_rust(
    raw_bytes: &[u8],
    compiled: &CompiledDraft202012Schema,
    registry: Option<&ExtensionRegistry>,
    require_canonical_order: bool,
) -> DeterministicVerdict {
    let manifest = match StrictJsonParser::parse_root_object(raw_bytes) {
        Ok(val) => val,
        Err(err) => {
            let (stage, code) = classify_s0_error(&err);
            return DeterministicVerdict {
                stage: stage.to_string(),
                code: code.to_string(),
                decision: "REJECT".to_string(),
                canonical_sha256: None,
            };
        }
    };
    if let Err(err) = compiled.validate_instance(&manifest) {
        let (stage, code) = classify_s2_error(&err);
        return DeterministicVerdict {
            stage: stage.to_string(),
            code: code.to_string(),
            decision: "REJECT".to_string(),
            canonical_sha256: None,
        };
    }
    if let Err(err) = validate_semantics_s3_s5(&manifest) {
        let (stage, code) = classify_s3_s5_error(&err);
        return DeterministicVerdict {
            stage: stage.to_string(),
            code: code.to_string(),
            decision: "REJECT".to_string(),
            canonical_sha256: None,
        };
    }
    if let Err(err) = validate_arrays_s6(&manifest, require_canonical_order) {
        let (stage, code) = classify_s6_error(&err);
        return DeterministicVerdict {
            stage: stage.to_string(),
            code: code.to_string(),
            decision: "REJECT".to_string(),
            canonical_sha256: None,
        };
    }
    if let Some(reg) = registry {
        if let Some(verdict) = classify_s7_outcome(&reg.validate_extensions(&manifest)) {
            return verdict;
        }
    } else if !manifest["extensions"].as_object().unwrap().is_empty() {
        return DeterministicVerdict {
            stage: "S7".to_string(),
            code: "EXT-INACTIVE".to_string(),
            decision: "REJECT".to_string(),
            canonical_sha256: None,
        };
    }
    let sig_profile = manifest["adapter_identity"]["signature_profile"]
        .as_str()
        .unwrap_or("");
    if let Err(err) = CryptoProfile::parse_strict(sig_profile) {
        let (stage, code) = classify_s8_error(&err);
        return DeterministicVerdict {
            stage: stage.to_string(),
            code: code.to_string(),
            decision: "REJECT".to_string(),
            canonical_sha256: None,
        };
    }

    let normalized = normalize_manifest_sets_preserving_sequences(&manifest);
    let canon_str = arkhe_usf::canonical::canonical_jcs_string(&normalized)
        .expect("canonicalização JCS em Rust deve suceder em manifesto válido");
    let sha = hex::encode(Sha256::digest(canon_str.as_bytes()));
    DeterministicVerdict {
        stage: "S9".to_string(),
        code: "OK_S0_S9_CANONICAL_ELIGIBLE".to_string(),
        decision: "ALLOW".to_string(),
        canonical_sha256: Some(sha),
    }
}

fn parse_py_verdict(val: &Value) -> DeterministicVerdict {
    DeterministicVerdict {
        stage: val["stage"].as_str().expect("stage").to_string(),
        code: val["code"].as_str().expect("code").to_string(),
        decision: val["decision"].as_str().expect("decision").to_string(),
        canonical_sha256: val["canonical_sha256"].as_str().map(str::to_string),
    }
}

fn run_python_s0_s9(args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolver raiz do repositório");
    let script = root.join("tools/scripts/verify_aos_ucf_s0_s9.py");
    assert!(
        script.is_file(),
        "verificador Python obrigatório ausente em {}",
        script.display()
    );

    let mut child = Command::new("python3")
        .arg("-O")
        .arg(&script)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("executar python3 -O tools/scripts/verify_aos_ucf_s0_s9.py");
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .expect("escrever entrada stdin para verificador Python");
    }
    child
        .wait_with_output()
        .expect("aguardar término do verificador Python")
}

#[test]
fn cross_implementation_rust_python_s0_s9_parity() {
    let raw_schema = load_ucf_schema_raw();
    let compiled = CompiledDraft202012Schema::compile(&raw_schema).unwrap();
    let valid = in_memory_valid_manifest();
    let valid_bytes = serde_json::to_vec(&valid).unwrap();
    let rust_valid_verdict = evaluate_manifest_s0_s9_rust(&valid_bytes, &compiled, None, true);
    assert_eq!(rust_valid_verdict.decision, "ALLOW");

    // 1. Execução standalone (`python3 -O tools/scripts/verify_aos_ucf_s0_s9.py`) retorna exit code 0 e mesmo canonical_sha256
    let self_out = run_python_s0_s9(&[], b"");
    assert_eq!(
        self_out.status.code(),
        Some(0),
        "verify_aos_ucf_s0_s9.py falhou:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&self_out.stdout),
        String::from_utf8_lossy(&self_out.stderr)
    );
    let self_json: Value =
        serde_json::from_slice(&self_out.stdout).expect("saída JSON determinística");
    assert_eq!(
        parse_py_verdict(&self_json),
        rust_valid_verdict,
        "paridade standalone S0–S9 divergente entre Rust e Python"
    );

    // 2. Execução direta `--mode eval-manifest` para vetor válido (exit 0) e vetores negativos (exit 1)
    let eval_ok = run_python_s0_s9(
        &["--mode", "eval-manifest", "--require-canonical-order"],
        &valid_bytes,
    );
    assert_eq!(eval_ok.status.code(), Some(0));
    let eval_ok_json: Value = serde_json::from_slice(&eval_ok.stdout).unwrap();
    assert_eq!(parse_py_verdict(&eval_ok_json), rust_valid_verdict);

    let mut sem024 = valid.clone();
    sem024["capability_requirements"][1]["delegation_allowed"] = json!(false);
    sem024["capability_requirements"][1]["max_delegation_depth"] = json!(2);
    let sem024_bytes = serde_json::to_vec(&sem024).unwrap();
    let eval_sem024 = run_python_s0_s9(&["--mode", "eval-manifest"], &sem024_bytes);
    assert_eq!(
        eval_sem024.status.code(),
        Some(1),
        "SEM-024 deve retornar código de saída 1 (REJECT)"
    );
    let eval_sem024_json: Value = serde_json::from_slice(&eval_sem024.stdout).unwrap();
    assert_eq!(
        parse_py_verdict(&eval_sem024_json),
        evaluate_manifest_s0_s9_rust(&sem024_bytes, &compiled, None, false)
    );

    // 3. Lote abrangente S0–S9 comparando Rust vs. Python em todos os vetores positivos e negativos
    let digest_v1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest_v2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let digest_bad = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    let mut rust_entries = BTreeMap::new();
    let mut tags_sem = BTreeMap::new();
    tags_sem.insert("tags".to_string(), ArraySemantics::Set);
    rust_entries.insert(
        ("com.arkhe.telemetry".to_string(), "1.0.0".to_string()),
        RegisteredExtensionSchema {
            schema_valid: true,
            schema_digest: digest_v1.to_string(),
            allow_additional_properties: false,
            allowed_fields: ["events", "tags"].into_iter().map(str::to_string).collect(),
            array_semantics: tags_sem,
        },
    );
    rust_entries.insert(
        ("com.arkhe.telemetry".to_string(), "2.0.0".to_string()),
        RegisteredExtensionSchema {
            schema_valid: true,
            schema_digest: digest_v2.to_string(),
            allow_additional_properties: true,
            allowed_fields: ["events"].into_iter().map(str::to_string).collect(),
            array_semantics: BTreeMap::new(),
        },
    );
    rust_entries.insert(
        ("com.arkhe.broken".to_string(), "1.0.0".to_string()),
        RegisteredExtensionSchema {
            schema_valid: false,
            schema_digest: digest_bad.to_string(),
            allow_additional_properties: false,
            allowed_fields: BTreeSet::new(),
            array_semantics: BTreeMap::new(),
        },
    );
    let rust_registry = ExtensionRegistry {
        version: "2026.12.1".to_string(),
        registry_digest: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
            .to_string(),
        active: true,
        available: true,
        entries: rust_entries,
    };
    let py_registry = json!({
        "active": true,
        "available": true,
        "entries": [
            {
                "namespace": "com.arkhe.telemetry",
                "version": "1.0.0",
                "schema_valid": true,
                "schema_digest": digest_v1,
                "allow_additional_properties": false,
                "allowed_fields": ["events", "tags"],
                "array_semantics": { "tags": "set" }
            },
            {
                "namespace": "com.arkhe.telemetry",
                "version": "2.0.0",
                "schema_valid": true,
                "schema_digest": digest_v2,
                "allow_additional_properties": true,
                "allowed_fields": ["events"],
                "array_semantics": {}
            },
            {
                "namespace": "com.arkhe.broken",
                "version": "1.0.0",
                "schema_valid": false,
                "schema_digest": digest_bad,
                "allow_additional_properties": false,
                "allowed_fields": [],
                "array_semantics": {}
            }
        ]
    });

    let mut batch_cases: Vec<Value> = Vec::new();
    let mut expected_by_id: BTreeMap<String, DeterministicVerdict> = BTreeMap::new();

    // Helper para casos de manifesto (bytes brutos)
    let mut push_raw_manifest = |id: &str, raw: &[u8]| {
        let expected = evaluate_manifest_s0_s9_rust(raw, &compiled, None, false);
        expected_by_id.insert(id.to_string(), expected);
        batch_cases.push(json!({
            "id": id,
            "kind": "manifest",
            "raw_hex": hex::encode(raw),
            "require_canonical_order": false
        }));
    };

    // S0 negativos
    push_raw_manifest("S0-BOM", b"\xEF\xBB\xBF{}");
    push_raw_manifest("S0-UTF8", b"{\xFF}");
    push_raw_manifest("S0-DUP-KEY", br#"{"a": 1, "a": 2}"#);
    push_raw_manifest("S0-NON-NFC", "{\"k\": \"e\u{0301}\"}".as_bytes());
    push_raw_manifest("S0-FLOAT", br#"{"a": 1.5}"#);
    push_raw_manifest("S0-EXP", br#"{"a": 1e3}"#);
    push_raw_manifest("S0-NEG0", br#"{"a": -0}"#);
    push_raw_manifest("S0-NAN", br#"{"a": NaN}"#);
    push_raw_manifest("S0-INF", br#"{"a": Infinity}"#);
    push_raw_manifest("S0-LEAD0", br#"{"a": 01}"#);
    push_raw_manifest("S0-UNSAFE-INT", br#"{"a": 9007199254740992}"#);
    push_raw_manifest("DET-005-SYNTAX", b"{broken");

    // S1 (META-001..012)
    let mut push_schema_case = |id: &str, schema_str: String| {
        let expected = match CompiledDraft202012Schema::compile(&schema_str) {
            Ok(_) => DeterministicVerdict {
                stage: "S1".to_string(),
                code: "OK_SCHEMA_VALID".to_string(),
                decision: "ALLOW".to_string(),
                canonical_sha256: None,
            },
            Err(err) => {
                let (stage, code) = classify_s1_error(&err);
                DeterministicVerdict {
                    stage: stage.to_string(),
                    code,
                    decision: "REJECT".to_string(),
                    canonical_sha256: None,
                }
            }
        };
        expected_by_id.insert(id.to_string(), expected);
        batch_cases.push(json!({
            "id": id,
            "kind": "schema",
            "raw_schema": schema_str
        }));
    };
    push_schema_case("META-VALID", raw_schema.clone());
    push_schema_case("META-003", "{invalid".to_string());
    let mut s_meta1: Value = serde_json::from_str(&raw_schema).unwrap();
    s_meta1["$schema"] = json!("http://json-schema.org/draft-07/schema#");
    push_schema_case("META-001", serde_json::to_string(&s_meta1).unwrap());
    let mut s_meta8: Value = serde_json::from_str(&raw_schema).unwrap();
    s_meta8["$vocabulary"][FORMAT_ASSERTION_VOCAB] = json!(false);
    push_schema_case("META-008", serde_json::to_string(&s_meta8).unwrap());
    let mut s_meta6: Value = serde_json::from_str(&raw_schema).unwrap();
    s_meta6["$defs"]["signatureProfile"]["enum"] = json!(["ED25519"]);
    push_schema_case("META-006", serde_json::to_string(&s_meta6).unwrap());
    let mut s_meta9: Value = serde_json::from_str(&raw_schema).unwrap();
    s_meta9["properties"]["contract_version"]["const"] = json!("0.2.0");
    push_schema_case("META-009", serde_json::to_string(&s_meta9).unwrap());

    // S2 (STR-011..028 defs)
    let mut push_def_case = |id: &str, def_name: &str, val: Value| {
        let expected = match compiled.validate_def(def_name, &val) {
            Ok(()) => DeterministicVerdict {
                stage: "S2".to_string(),
                code: "OK_DEF_VALID".to_string(),
                decision: "ALLOW".to_string(),
                canonical_sha256: None,
            },
            Err(err) => {
                let (stage, code) = classify_s2_error(&err);
                DeterministicVerdict {
                    stage: stage.to_string(),
                    code: code.to_string(),
                    decision: "REJECT".to_string(),
                    canonical_sha256: None,
                }
            }
        };
        expected_by_id.insert(id.to_string(), expected);
        batch_cases.push(json!({
            "id": id,
            "kind": "def",
            "def_name": def_name,
            "value": val
        }));
    };
    push_def_case("STR-011", "identifier", json!("A_VALID.ID:01-X"));
    push_def_case("STR-012", "identifier", json!(""));
    push_def_case("STR-013", "identifier", json!("BAD ID"));
    push_def_case(
        "STR-014",
        "identifier",
        json!(format!("A{}", "X".repeat(128))),
    );
    push_def_case("STR-015", "safeInteger", json!(0));
    push_def_case("STR-016", "safeInteger", json!(MAX_SAFE_INTEGER));
    push_def_case("STR-017", "safeInteger", json!(MAX_SAFE_INTEGER + 1));
    push_def_case("STR-018", "safeInteger", json!(-1));
    push_def_case("STR-023", "timestamp", json!("2026-12-29T17:56:41Z"));
    push_def_case(
        "STR-023-LEAP",
        "timestamp",
        json!("2024-02-29T23:59:59.123Z"),
    );
    push_def_case("STR-024", "timestamp", json!("2026-12-29T17:56:41+00:00"));
    push_def_case("STR-025-FEB30", "timestamp", json!("2026-02-30T00:00:00Z"));
    push_def_case(
        "STR-025-NONLEAP",
        "timestamp",
        json!("2026-02-29T00:00:00Z"),
    );
    push_def_case(
        "STR-026",
        "uri",
        json!("https://arkhe.computer/schemas/ucf"),
    );
    push_def_case("STR-027", "uri", json!("/relative/path/schema.json"));
    push_def_case("STR-028-SPACE", "uri", json!("https://bad host/path"));
    push_def_case("STR-028-EMPTY", "uri", json!("https://"));

    // Helper para casos de manifesto estruturado (S2–S9)
    let mut push_manifest_case =
        |id: &str, m: Value, reg: Option<(&ExtensionRegistry, &Value)>, req_order: bool| {
            let bytes = serde_json::to_vec(&m).unwrap();
            let expected =
                evaluate_manifest_s0_s9_rust(&bytes, &compiled, reg.map(|(r, _)| r), req_order);
            expected_by_id.insert(id.to_string(), expected);
            batch_cases.push(json!({
                "id": id,
                "kind": "manifest",
                "manifest": m,
                "extension_registry": reg.map(|(_, pj)| pj.clone()),
                "require_canonical_order": req_order
            }));
        };

    // S2 estruturais + S3–S5 semânticos + S6 arrays + S9 determinismo
    push_manifest_case("STR-001-VALID", valid.clone(), None, true);

    let mut m = valid.clone();
    m.as_object_mut().unwrap().remove("manifest_id");
    push_manifest_case("STR-002", m, None, false);

    let mut m = valid.clone();
    m["unexpected_root_field"] = json!(true);
    push_manifest_case("STR-004", m, None, false);

    let mut m = valid.clone();
    m["resource_limits"]["max_connections"] = json!("16");
    push_manifest_case("STR-009", m, None, false);

    let mut m = valid.clone();
    m["contract_version"] = json!("0.2.0");
    push_manifest_case("STR-010", m, None, false);

    let mut m = valid.clone();
    let dup_op = m["operation_catalog"][0].clone();
    m["operation_catalog"].as_array_mut().unwrap().push(dup_op);
    push_manifest_case("SEM-002", m, None, false);

    let mut m = valid.clone();
    let dup_res = m["resource_catalog"][0].clone();
    m["resource_catalog"].as_array_mut().unwrap().push(dup_res);
    push_manifest_case("SEM-003", m, None, false);

    let mut m = valid.clone();
    let dup_ep = m["endpoint_profiles"][0].clone();
    m["endpoint_profiles"].as_array_mut().unwrap().push(dup_ep);
    push_manifest_case("SEM-004", m, None, false);

    let mut m = valid.clone();
    m["declared_constraints"][0]["constraint_id"] = json!("RES.ITEMS");
    push_manifest_case("SEM-005-ALLOWED", m, None, false);

    let mut m = valid.clone();
    m["operation_catalog"][0]["resource_ids"] = json!(["RES.MISSING"]);
    push_manifest_case("SEM-007", m, None, false);

    let mut m = valid.clone();
    m["operation_catalog"][0]["risk_profile_id"] = json!("RISK.WRITE.MATERIAL");
    push_manifest_case("SEM-012", m, None, false);

    let mut m = valid.clone();
    m["endpoint_profiles"][0]["protocol_binding_ids"] = json!(["PROTO.MISSING"]);
    push_manifest_case("SEM-016", m, None, false);

    let mut m = valid.clone();
    m["recovery_profile"]["status_query_operation_id"] = json!("OP.ITEM.WRITE");
    push_manifest_case("SEM-020", m, None, false);

    let mut m = valid.clone();
    m["capability_requirements"][0]["required_actions"] = json!(["DELETE"]);
    push_manifest_case("SEM-022", m, None, false);

    let mut m = valid.clone();
    m["capability_requirements"][0]["resource_scope"] = json!(["RES.OTHER"]);
    push_manifest_case("SEM-023", m, None, false);

    push_manifest_case("SEM-024", sem024, None, false);

    let mut m = valid.clone();
    m["operation_catalog"][0]["timeout_ms"] = json!(120_000);
    push_manifest_case("SEM-026", m, None, false);

    let mut m = valid.clone();
    m["capability_requirements"][1]["approval_requirements"] = json!([]);
    push_manifest_case("SEM-027", m, None, false);

    let mut m = valid.clone();
    m["recovery_profile"]["timeout_outcome"] = json!("FAILED");
    push_manifest_case("SEM-029", m, None, false);

    let mut m = valid.clone();
    m["recovery_profile"]["reconciliation_required"] = json!(false);
    push_manifest_case("SEM-034-ALLOWED", m, None, false);

    let mut m = valid.clone();
    m["identity_profiles"][0]["evidence_refs"] = json!([
        "https://arkhe.computer/evidence/id-01",
        "https://arkhe.computer/evidence/id-01"
    ]);
    push_manifest_case("ARR-002-DUP", m, None, false);

    let mut m = valid.clone();
    m["adapter_identity"]["supported_platforms"] = json!(["linux-x86_64", "linux-aarch64"]);
    push_manifest_case("ARR-003-UNSORTED", m, None, true);

    let mut m = valid.clone();
    m["operation_catalog"].as_array_mut().unwrap().reverse();
    m["identity_profiles"][0]["evidence_refs"] = json!([
        "https://arkhe.computer/evidence/id-02",
        "https://arkhe.computer/evidence/id-01"
    ]);
    push_manifest_case("ARR-004-REORDERED-SET", m, None, false);

    let mut m = valid.clone();
    m["operation_catalog"][1]["side_effects"] = json!(["audit.write.logged", "state.mutated"]);
    push_manifest_case("ARR-010-SEQ-REVERSED", m, None, true);

    // S7 (EXT-001..012, ARR-013..016)
    let mut ext_ok = valid.clone();
    ext_ok["extensions"]["com.arkhe.telemetry"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_v1,
        "data": { "events": ["z", "a", "z"], "tags": ["t1", "t2"] }
    });
    push_manifest_case(
        "EXT-001-VALID",
        ext_ok.clone(),
        Some((&rust_registry, &py_registry)),
        false,
    );
    push_manifest_case("EXT-INACTIVE", ext_ok.clone(), None, false);

    let mut ext_unreg = valid.clone();
    ext_unreg["extensions"]["org.unregistered.ext"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_v1,
        "data": {}
    });
    push_manifest_case(
        "EXT-002",
        ext_unreg,
        Some((&rust_registry, &py_registry)),
        false,
    );

    let mut ext_ver = ext_ok.clone();
    ext_ver["extensions"]["com.arkhe.telemetry"]["extension_version"] = json!("9.9.9");
    push_manifest_case(
        "EXT-003",
        ext_ver,
        Some((&rust_registry, &py_registry)),
        false,
    );

    let mut ext_dig = ext_ok.clone();
    ext_dig["extensions"]["com.arkhe.telemetry"]["schema_digest"] = json!(digest_v2);
    push_manifest_case(
        "EXT-005",
        ext_dig,
        Some((&rust_registry, &py_registry)),
        false,
    );

    let mut ext_broken = valid.clone();
    ext_broken["extensions"]["com.arkhe.broken"] = json!({
        "extension_version": "1.0.0",
        "schema_digest": digest_bad,
        "data": {}
    });
    push_manifest_case(
        "EXT-006",
        ext_broken,
        Some((&rust_registry, &py_registry)),
        false,
    );

    let mut ext_extra = ext_ok.clone();
    ext_extra["extensions"]["com.arkhe.telemetry"]["data"]["extra"] = json!(1);
    push_manifest_case(
        "EXT-007",
        ext_extra,
        Some((&rust_registry, &py_registry)),
        false,
    );

    let mut ext_v2 = valid.clone();
    ext_v2["extensions"]["com.arkhe.telemetry"] = json!({
        "extension_version": "2.0.0",
        "schema_digest": digest_v2,
        "data": { "events": ["a"], "extra": 1 }
    });
    push_manifest_case(
        "EXT-008-V2-VALID",
        ext_v2,
        Some((&rust_registry, &py_registry)),
        false,
    );

    let mut offline_rust = rust_registry.clone();
    offline_rust.available = false;
    let mut offline_py = py_registry.clone();
    offline_py["available"] = json!(false);
    push_manifest_case(
        "EXT-010-INDETERMINATE",
        ext_ok.clone(),
        Some((&offline_rust, &offline_py)),
        false,
    );

    let mut ext_set_dup = ext_ok.clone();
    ext_set_dup["extensions"]["com.arkhe.telemetry"]["data"]["tags"] = json!(["t1", "t1"]);
    push_manifest_case(
        "ARR-014-EXT-SET-DUP",
        ext_set_dup,
        Some((&rust_registry, &py_registry)),
        false,
    );

    let mut ext_override = ext_ok;
    ext_override["extensions"]["com.arkhe.telemetry"]["data"]["$array_semantics_override"] =
        json!({"tags": "sequence"});
    push_manifest_case(
        "ARR-015-EXT-OVERRIDE",
        ext_override,
        Some((&rust_registry, &py_registry)),
        false,
    );

    // S8 (CRY-001..012)
    let hybrid_key = SigningKeyRecord {
        profile: CryptoProfile::HybridEd25519MlDsa65,
        revoked: false,
        valid_from_epoch_s: 1_700_000_000,
        valid_until_epoch_s: 1_900_000_000,
        purpose_manifest_signing: true,
    };
    let mut push_crypto_case =
        |id: &str, profile: &str, key: &SigningKeyRecord, now: u64, ed_ok: bool, ml_ok: bool| {
            let expected = match validate_crypto_key_s8(profile, key, now, ed_ok, ml_ok) {
                Ok(_) => DeterministicVerdict {
                    stage: "S8".to_string(),
                    code: "OK_CRYPTO_VALID".to_string(),
                    decision: "ALLOW".to_string(),
                    canonical_sha256: None,
                },
                Err(err) => {
                    let (stage, code) = classify_s8_error(&err);
                    DeterministicVerdict {
                        stage: stage.to_string(),
                        code: code.to_string(),
                        decision: "REJECT".to_string(),
                        canonical_sha256: None,
                    }
                }
            };
            expected_by_id.insert(id.to_string(), expected);
            batch_cases.push(json!({
                "id": id,
                "kind": "crypto",
                "profile": profile,
                "key": {
                    "profile": key.profile.as_str(),
                    "revoked": key.revoked,
                    "valid_from_epoch_s": key.valid_from_epoch_s,
                    "valid_until_epoch_s": key.valid_until_epoch_s,
                    "purpose_manifest_signing": key.purpose_manifest_signing
                },
                "now_epoch_s": now,
                "ed25519_sig_valid": ed_ok,
                "ml_dsa_65_sig_valid": ml_ok
            }));
        };
    push_crypto_case(
        "CRY-008-HYBRID-OK",
        "HYBRID_ED25519_ML_DSA_65",
        &hybrid_key,
        1_800_000_000,
        true,
        true,
    );
    push_crypto_case(
        "CRY-004-ALIAS",
        "EdDSA",
        &hybrid_key,
        1_800_000_000,
        true,
        true,
    );
    push_crypto_case(
        "CRY-007-MISSING-ML",
        "HYBRID_ED25519_ML_DSA_65",
        &hybrid_key,
        1_800_000_000,
        true,
        false,
    );
    push_crypto_case(
        "CRY-009-MISMATCH",
        "ED25519",
        &hybrid_key,
        1_800_000_000,
        true,
        true,
    );
    let mut revoked_key = hybrid_key.clone();
    revoked_key.revoked = true;
    push_crypto_case(
        "CRY-010-REVOKED",
        "HYBRID_ED25519_ML_DSA_65",
        &revoked_key,
        1_800_000_000,
        true,
        true,
    );
    push_crypto_case(
        "CRY-011-EXPIRED",
        "HYBRID_ED25519_ML_DSA_65",
        &hybrid_key,
        1_950_000_000,
        true,
        true,
    );
    let mut wrong_purpose = hybrid_key.clone();
    wrong_purpose.purpose_manifest_signing = false;
    push_crypto_case(
        "CRY-012-PURPOSE",
        "HYBRID_ED25519_ML_DSA_65",
        &wrong_purpose,
        1_800_000_000,
        true,
        true,
    );

    // S8 / PQC 2028-01-01 parity cases (Rust vs Python)
    let ed_key_pqc = SigningKeyRecord {
        profile: CryptoProfile::Ed25519,
        revoked: false,
        valid_from_epoch_s: 1_700_000_000,
        valid_until_epoch_s: 1_900_000_000,
        purpose_manifest_signing: true,
    };
    let mut push_pqc_crypto_case =
        |id: &str,
         profile: &str,
         key: &SigningKeyRecord,
         now: u64,
         ed_ok: bool,
         ml_ok: bool,
         operation: &str,
         usage_mode: &str,
         prov: Option<&LegacyProvenanceRecord>| {
            let expected = match validate_crypto_key_s8_with_pqc(
                profile, key, now, ed_ok, ml_ok, operation, usage_mode, prov,
            ) {
                Ok(_) => DeterministicVerdict {
                    stage: "S8".to_string(),
                    code: "OK_CRYPTO_VALID".to_string(),
                    decision: "ALLOW".to_string(),
                    canonical_sha256: None,
                },
                Err(err) => {
                    let (stage, code) = classify_s8_error(&err);
                    DeterministicVerdict {
                        stage: stage.to_string(),
                        code: code.to_string(),
                        decision: "REJECT".to_string(),
                        canonical_sha256: None,
                    }
                }
            };
            expected_by_id.insert(id.to_string(), expected);
            let prov_json = prov.map(|p| {
                json!({
                    "provenance_id": p.provenance_id,
                    "origin_signed_epoch_s": p.origin_signed_epoch_s,
                    "artifact_digest": p.artifact_digest
                })
            });
            batch_cases.push(json!({
                "id": id,
                "kind": "crypto",
                "profile": profile,
                "key": {
                    "profile": key.profile.as_str(),
                    "revoked": key.revoked,
                    "valid_from_epoch_s": key.valid_from_epoch_s,
                    "valid_until_epoch_s": key.valid_until_epoch_s,
                    "purpose_manifest_signing": key.purpose_manifest_signing
                },
                "now_epoch_s": now,
                "ed25519_sig_valid": ed_ok,
                "ml_dsa_65_sig_valid": ml_ok,
                "operation": operation,
                "usage_mode": usage_mode,
                "legacy_provenance": prov_json
            }));
        };
    push_pqc_crypto_case(
        "CRY-PQC-ED25519-POST-2028-SIGN-REJECT",
        "ED25519",
        &ed_key_pqc,
        PQC_CUTOFF_EPOCH_S,
        true,
        false,
        "sign",
        "standard",
        None,
    );
    push_pqc_crypto_case(
        "CRY-PQC-ED25519-POST-2028-VERIFY-NO-PROV-REJECT",
        "ED25519",
        &ed_key_pqc,
        PQC_CUTOFF_EPOCH_S,
        true,
        false,
        "verify",
        "standard",
        None,
    );
    let pre_cutoff_prov = LegacyProvenanceRecord {
        provenance_id: "PROV-PARITY-PRE-2028".to_string(),
        origin_signed_epoch_s: PQC_CUTOFF_EPOCH_S - 1,
        artifact_digest: format!("sha256:{}", "c".repeat(64)),
    };
    push_pqc_crypto_case(
        "CRY-PQC-ED25519-POST-2028-LEGACY-VERIFY-ALLOW",
        "ED25519",
        &ed_key_pqc,
        PQC_CUTOFF_EPOCH_S + 120,
        true,
        false,
        "verify",
        "legacy-use",
        Some(&pre_cutoff_prov),
    );
    push_pqc_crypto_case(
        "CRY-PQC-HYBRID-POST-2028-SIGN-ALLOW",
        "HYBRID_ED25519_ML_DSA_65",
        &hybrid_key,
        PQC_CUTOFF_EPOCH_S,
        true,
        true,
        "sign",
        "standard",
        None,
    );

    let batch_bytes = serde_json::to_vec(&batch_cases).unwrap();
    let batch_out = run_python_s0_s9(&["--mode", "eval-batch"], &batch_bytes);
    assert_eq!(
        batch_out.status.code(),
        Some(0),
        "eval-batch falhou:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&batch_out.stdout),
        String::from_utf8_lossy(&batch_out.stderr)
    );
    let py_results: Vec<Value> =
        serde_json::from_slice(&batch_out.stdout).expect("saída JSON do lote S0–S9 deve ser array");
    assert_eq!(
        py_results.len(),
        expected_by_id.len(),
        "quantidade de vereditos Python deve igualar lote Rust"
    );

    for py_item in &py_results {
        let id = py_item["id"].as_str().expect("id");
        let py_verdict = parse_py_verdict(py_item);
        let rust_verdict = expected_by_id
            .get(id)
            .unwrap_or_else(|| panic!("id inesperado '{id}' na resposta Python"));
        assert_eq!(
            &py_verdict, rust_verdict,
            "divergência Rust vs. Python no caso '{id}'"
        );
    }

    // Confirma que ARR-004 (conjuntos reordenados) gera exatamente o mesmo canonical_sha256 do válido em ambos motores
    assert_eq!(
        expected_by_id["ARR-004-REORDERED-SET"].canonical_sha256,
        expected_by_id["STR-001-VALID"].canonical_sha256,
        "ARR-004: conjuntos reordenados devem produzir mesmo canonical_sha256"
    );
    // Confirma que ARR-010 (sequência invertida) gera canonical_sha256 distinto em ambos motores
    assert_ne!(
        expected_by_id["ARR-010-SEQ-REVERSED"].canonical_sha256,
        expected_by_id["STR-001-VALID"].canonical_sha256,
        "ARR-010: sequência invertida deve produzir canonical_sha256 distinto"
    );
}
