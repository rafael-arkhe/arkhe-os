//! Verificador paralelo em Rust para `ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1`
//! e suíte completa de 32 vetores `CAN-T001..CAN-T032` (RFC 8785 JCS, UTF-8/Unicode 18.0.0 NFC,
//! domínio numérico sem ponto flutuante, separação de 6 domínios SHA-256 e assinatura
//! PureEdDSA Ed25519 RFC 8032 com `LENGTH_PREFIX UINT32_BE`).
//!
//! Reutiliza diretamente `arkhe_usf::aos_json_c14n_1` e `usf_contracts::canon::sha256_bytes_hex`,
//! garantindo paridade bit-a-bit contra `tests/test_arkhe_hardware_canonicalization_contract.py`
//! no job `aos-json-c14n-ucf-guard` de `.github/workflows/contracts-guard.yml`.
//!
//! Guardrail 1 (teste consumidor que falha se o perfil ou vetores forem removidos/alterados):
//! `crates/arkhe-usf/tests/arkhe_hardware_c14n_v01_conformance_test.rs::verifies_all_can_t001_to_t032_vectors_bit_exact_and_fail_closed`

use std::collections::BTreeSet;
use std::path::PathBuf;

use arkhe_usf::aos_json_c14n_1::{
    canonicalize_aos_json_c14n_1, parse_aos_json_c14n_1_bytes, sign_ed25519_preimage,
    verify_ed25519_preimage, AosJsonC14nError, ArrayPolicy, ArraySemantics, CanonicalizeOptions,
    AOS_JSON_C14N_1_SAFE_UINT_MAX, AOS_JSON_C14N_1_UNICODE_VERSION,
};
use serde_json::{Map, Number, Value};
use unicode_normalization::is_nfc;
use usf_contracts::canon::{canonical_jcs_bytes, sha256_bytes_hex};

const PROFILE_REL_PATH: &str = "docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json";
const PARENT_PROFILE_REL_PATH: &str = "docs/contracts/AOS-JSON-C14N-1-PROFILE.json";
const SIG_MAGIC_NULL_TERMINATED: &[u8] = b"ARKHE:HARDWARE:SIG:V1\0";
const SIGNATURE_V1_MAGIC_NULL_TERMINATED: &[u8] = b"ARKHE:HARDWARE:SIGNATURE:V1\0";
const SAFE_SIGNED_INT_MIN: i64 = -9_007_199_254_740_991;
const SAFE_SIGNED_INT_MAX: i64 = 9_007_199_254_740_991;
const EVIDENCE_V02_MAX_PAYLOAD_BYTES: usize = 16_777_216;
const EVIDENCE_V02_MAX_NESTING_DEPTH: usize = 32;
const EVIDENCE_V02_MAX_OBJECT_PROPERTIES: usize = 4_096;
const EVIDENCE_V02_MAX_ARRAY_ITEMS: usize = 65_536;
const PPM_MAX: u64 = 1_000_000;
const PPB_MAX: u64 = 1_000_000_000;
const BPS_MAX: u64 = 10_000;
const MAX_DECIMAL_FRAC_DIGITS: usize = 12;
const MAX_SIGNED_SCALE_POWER10: u64 = 12;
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

fn map_aos_error_code(err: &AosJsonC14nError) -> &'static str {
    match err {
        AosJsonC14nError::InvalidUtf8 { .. } => "REJECTED_INVALID_UTF8",
        AosJsonC14nError::Utf8BomForbidden => "REJECTED_UTF8_BOM",
        AosJsonC14nError::EmptyInput => "REJECTED_EMPTY_INPUT",
        AosJsonC14nError::MaxDepthExceeded { .. } => "REJECTED_MAX_DEPTH_EXCEEDED",
        AosJsonC14nError::JsonSyntax { .. } => "REJECTED_JSON_SYNTAX",
        AosJsonC14nError::TrailingData { .. } => "REJECTED_TRAILING_DATA",
        AosJsonC14nError::RootMustBeObject => "REJECTED_ROOT_MUST_BE_OBJECT",
        AosJsonC14nError::LoneSurrogate { .. } => "REJECTED_LONE_SURROGATE",
        AosJsonC14nError::RejectedNonNfcString { .. } => "REJECTED_NON_NFC_STRING",
        AosJsonC14nError::RejectedDuplicateKey { .. } => "REJECTED_DUPLICATE_KEY",
        AosJsonC14nError::RejectedNegativeOrNegZero { .. } => "REJECTED_NEGATIVE_OR_NEG_ZERO",
        AosJsonC14nError::RejectedFloatOrExponent { .. } => "REJECTED_FLOAT_OR_EXPONENT",
        AosJsonC14nError::RejectedLeadingZeroNumber { .. } => "REJECTED_LEADING_ZERO_NUMBER",
        AosJsonC14nError::RejectedIntegerOutOfSafeRange { .. } => {
            "REJECTED_INTEGER_OUT_OF_SAFE_RANGE"
        }
        AosJsonC14nError::RejectedNonFiniteNumber { .. } => "REJECTED_NON_FINITE_NUMBER",
        AosJsonC14nError::RejectedDuplicateSetMember { .. } => "REJECTED_DUPLICATE_SET_MEMBER",
        AosJsonC14nError::RejectedInvalidSetElement { .. } => "REJECTED_INVALID_SET_ELEMENT",
        AosJsonC14nError::RejectedEnvelopeFieldInPayload { .. } => {
            "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD"
        }
        _ => "REJECTED_OTHER",
    }
}

fn validate_hardware_metrology_fields(node: &Value) -> Result<(), &'static str> {
    match node {
        Value::Object(map) => {
            if map.len() == 2 && map.contains_key("numerator") && map.contains_key("denominator") {
                let num = map["numerator"].as_u64().ok_or("REJECTED_JSON_SYNTAX")?;
                let den = map["denominator"].as_u64().ok_or("REJECTED_JSON_SYNTAX")?;
                if den == 0 {
                    return Err("REJECTED_ZERO_DENOMINATOR");
                }
                if num == 0 && den != 1 {
                    return Err("REJECTED_UNREDUCED_RATIONAL");
                }
                if num > 0 && gcd_u64(num, den) != 1 {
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
                    .as_u64()
                    .ok_or("REJECTED_JSON_SYNTAX")?;
                let scale = map["scale_power10"]
                    .as_u64()
                    .ok_or("REJECTED_JSON_SYNTAX")?;
                if scale > MAX_SIGNED_SCALE_POWER10 {
                    return Err("REJECTED_RATIO_SCALE_OUT_OF_BOUNDS");
                }
                if mag == 0 && sign == "NEG" {
                    return Err("REJECTED_NEGATIVE_OR_NEG_ZERO");
                }
                return Ok(());
            }

            for (key, value) in map {
                if key.ends_with("_ppm") {
                    let v = value
                        .as_u64()
                        .ok_or("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE")?;
                    if v > PPM_MAX {
                        return Err("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE");
                    }
                } else if key.ends_with("_ppb") {
                    let v = value
                        .as_u64()
                        .ok_or("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE")?;
                    if v > PPB_MAX {
                        return Err("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE");
                    }
                } else if key.ends_with("_bps") {
                    let v = value
                        .as_u64()
                        .ok_or("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE")?;
                    if v > BPS_MAX {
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

fn build_array_policy(rules_val: Option<&Value>) -> ArrayPolicy {
    let mut policy = ArrayPolicy::empty();
    let Some(arr) = rules_val.and_then(Value::as_array) else {
        return policy;
    };
    for rule in arr {
        let ptr = rule["pointer"].as_str().expect("pointer string");
        let kind = rule["kind"].as_str().expect("kind string");
        let sem = match kind {
            "sequence" => ArraySemantics::Sequence,
            "set_strings" => ArraySemantics::SetStrings,
            "set_catalog" => {
                let sort_key = rule["sort_key"].as_str().expect("sort_key string");
                ArraySemantics::SetCatalogByKey(sort_key.to_string())
            }
            other => panic!("semântica de array desconhecida: {other}"),
        };
        policy = policy.with_rule(ptr, sem);
    }
    policy
}

fn canonicalize_hardware_json(
    raw: &[u8],
    array_policy: ArrayPolicy,
) -> Result<(Vec<u8>, String), &'static str> {
    let parsed = parse_aos_json_c14n_1_bytes(raw, true).map_err(|e| map_aos_error_code(&e))?;
    if let Some(root_map) = parsed.as_object() {
        for field in FORBIDDEN_HW_ENVELOPE_FIELDS {
            if root_map.contains_key(*field) {
                return Err("REJECTED_ENVELOPE_FIELD_IN_PAYLOAD");
            }
        }
    }
    validate_hardware_metrology_fields(&parsed)?;

    let opts = CanonicalizeOptions {
        require_root_object: true,
        reject_envelope_fields_in_root: false,
        array_policy,
        extension_registry: None,
    };
    let out = canonicalize_aos_json_c14n_1(raw, &opts).map_err(|e| map_aos_error_code(&e))?;
    Ok((out.bytes, out.sha256_hex))
}

fn is_allowed_domain(domain_ascii: &str) -> bool {
    EXPECTED_DOMAINS
        .iter()
        .any(|(_, ascii)| *ascii == domain_ascii)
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
    assert_eq!(
        profile["numeric_domain"]["max_value"].as_u64(),
        Some(AOS_JSON_C14N_1_SAFE_UINT_MAX)
    );
    assert_eq!(
        profile["numeric_domain"]["forbid_floats"].as_bool(),
        Some(true)
    );
    assert_eq!(
        profile["hardware_signature_envelope"]["envelope_schema"]["additionalProperties"].as_bool(),
        Some(false)
    );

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

    // Valida os 6 separadores de domínio (prefix-free, null-terminated)
    let entries = profile["domain_separators"]["entries"]
        .as_array()
        .expect("domain_separators.entries");
    assert_eq!(entries.len(), EXPECTED_DOMAINS.len());
    let mut raw_domains = Vec::with_capacity(entries.len());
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
                    let (canon_bytes, jcs_sha) =
                        canonicalize_hardware_json(raw, ArrayPolicy::empty())
                            .expect("CAN-T025 canonicalize");
                    assert_eq!(
                        std::str::from_utf8(&canon_bytes).unwrap(),
                        vec["canonical_utf8"].as_str().unwrap()
                    );
                    assert_eq!(
                        hex::encode(&canon_bytes),
                        vec["canonical_hex"].as_str().unwrap()
                    );
                    assert_eq!(jcs_sha, vec["jcs_sha256"].as_str().unwrap());

                    let expected_map = vec["expected_domain_digests"]
                        .as_object()
                        .expect("expected_domain_digests");
                    let mut distinct = BTreeSet::new();
                    for (dom_key, dom_ascii) in EXPECTED_DOMAINS {
                        let actual = compute_hardware_domain_digest(dom_ascii, &canon_bytes)
                            .expect("domain digest");
                        let expected = expected_map[*dom_key].as_str().expect("expected hex");
                        assert_eq!(actual, expected, "{vec_id}:{dom_key}");
                        assert_ne!(actual, jcs_sha, "{vec_id}:{dom_key} == jcs");
                        distinct.insert(actual);
                    }
                    assert_eq!(distinct.len(), 6);
                }
                "sha256_avalanche_sensitivity" => {
                    let raw = vec["input_json"].as_str().expect("input_json").as_bytes();
                    let dom = vec["digest_domain"].as_str().expect("digest_domain");
                    let (canon_bytes, jcs_sha) =
                        canonicalize_hardware_json(raw, ArrayPolicy::empty())
                            .expect("CAN-T026 canonicalize");
                    let dom_sha =
                        compute_hardware_domain_digest(dom, &canon_bytes).expect("dom digest");
                    assert_eq!(jcs_sha, vec["jcs_sha256"].as_str().unwrap());
                    assert_eq!(dom_sha, vec["domain_digest_sha256"].as_str().unwrap());

                    let mut mutated = canon_bytes.clone();
                    let flip_idx = vec["flip_byte_index"].as_u64().unwrap() as usize;
                    let mask = vec["flip_xor_mask"].as_u64().unwrap() as u8;
                    mutated[flip_idx] ^= mask;
                    let mut_jcs = sha256_bytes_hex(&mutated);
                    let mut_dom =
                        compute_hardware_domain_digest(dom, &mutated).expect("mut dom digest");
                    assert_eq!(mut_jcs, vec["mutated_jcs_sha256"].as_str().unwrap());
                    assert_ne!(mut_jcs, jcs_sha);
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

                    let (canon_bytes, jcs_sha) = canonicalize_hardware_json(raw, policy.clone())
                        .unwrap_or_else(|e| panic!("{vec_id}: falha inesperada: {e}"));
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
                        dom_sha,
                        vec["domain_digest_sha256"].as_str().unwrap(),
                        "{vec_id}: domain_digest_sha256"
                    );
                    assert_ne!(dom_sha, jcs_sha, "{vec_id}: domain separation");

                    // Idempotência
                    let (recanon, rejcs) = canonicalize_hardware_json(&canon_bytes, policy.clone())
                        .expect("idempotência");
                    assert_eq!(recanon, canon_bytes, "{vec_id}: idempotência bytes");
                    assert_eq!(rejcs, jcs_sha, "{vec_id}: idempotência sha256");

                    if let Some(alt) = vec.get("input_json_alt").and_then(Value::as_str) {
                        let (alt_bytes, alt_sha) =
                            canonicalize_hardware_json(alt.as_bytes(), policy.clone())
                                .expect("input_json_alt");
                        assert_eq!(alt_bytes, canon_bytes, "{vec_id}: alt bytes");
                        assert_eq!(alt_sha, jcs_sha, "{vec_id}: alt sha256");
                    }

                    if let Some(perm) = vec.get("input_json_permuted").and_then(Value::as_str) {
                        let (perm_bytes, perm_sha) =
                            canonicalize_hardware_json(perm.as_bytes(), policy)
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

                        // Reprodução determinística Ed25519 via seed + verify_strict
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
                        let err = canonicalize_hardware_json(&raw, policy)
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

fn build_hardware_signature_v1_preimage(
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
    if !is_allowed_v02_domain(digest_domain) {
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
    out.extend_from_slice(SIGNATURE_V1_MAGIC_NULL_TERMINATED);
    push_length_prefixed(&mut out, signer_role.as_bytes())?;
    push_length_prefixed(&mut out, key_id.as_bytes())?;
    push_length_prefixed(&mut out, signature_profile.as_bytes())?;
    push_length_prefixed(&mut out, digest_domain.as_bytes())?;
    push_length_prefixed(&mut out, &digest_bytes)?;
    Ok(out)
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

    // 1. Limites operacionais (16 MiB, prof. 32, 4.096 props, 65.536 itens)
    let limits = &binding["operational_limits"];
    assert_eq!(limits["enforcement_mode"].as_str(), Some("FAIL_CLOSED"));
    assert_eq!(
        limits["max_payload_bytes"].as_u64(),
        Some(EVIDENCE_V02_MAX_PAYLOAD_BYTES as u64)
    );
    assert_eq!(limits["max_payload_mib"].as_u64(), Some(16));
    assert_eq!(
        limits["max_nesting_depth"].as_u64(),
        Some(EVIDENCE_V02_MAX_NESTING_DEPTH as u64)
    );
    assert_eq!(
        limits["max_object_properties"].as_u64(),
        Some(EVIDENCE_V02_MAX_OBJECT_PROPERTIES as u64)
    );
    assert_eq!(
        limits["max_array_items"].as_u64(),
        Some(EVIDENCE_V02_MAX_ARRAY_ITEMS as u64)
    );
    assert_eq!(
        limits["rejection_codes"]["max_payload_bytes_exceeded"].as_str(),
        Some("CAN-E022")
    );
    assert_eq!(
        limits["rejection_codes"]["max_nesting_depth_exceeded"].as_str(),
        Some("CAN-E023")
    );
    assert_eq!(
        limits["rejection_codes"]["max_object_properties_exceeded"].as_str(),
        Some("CAN-E024")
    );
    assert_eq!(
        limits["rejection_codes"]["max_array_items_exceeded"].as_str(),
        Some("CAN-E025")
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
        profile["numeric_domain"]["forbid_negative"].as_bool(),
        Some(true)
    );
    assert_eq!(profile["numeric_domain"]["min_value"].as_u64(), Some(0));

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

    // 4. Framing ARKHE:HARDWARE:SIGNATURE:V1 preservando ARKHE:HARDWARE:SIG:V1 na raiz
    let framing = &binding["signature_framing_v1"];
    assert_eq!(
        framing["magic_ascii"].as_str(),
        Some("ARKHE:HARDWARE:SIGNATURE:V1")
    );
    assert_eq!(
        framing["magic_null_terminated_hex"].as_str(),
        Some(hex::encode(SIGNATURE_V1_MAGIC_NULL_TERMINATED).as_str())
    );
    assert_eq!(
        framing["magic_bytes"].as_u64(),
        Some(SIGNATURE_V1_MAGIC_NULL_TERMINATED.len() as u64)
    );
    assert_eq!(
        framing["v01_legacy_magic_preserved"].as_str(),
        Some("ARKHE:HARDWARE:SIG:V1")
    );
    assert_eq!(
        profile["hardware_signature_envelope"]["signing_input_framing"]["magic_ascii"].as_str(),
        Some("ARKHE:HARDWARE:SIG:V1")
    );
    let allowed_domains = framing["allowed_domains"]
        .as_array()
        .expect("allowed_domains");
    assert_eq!(allowed_domains.len(), 9);

    // 5. Tabela de mapeamento HW-C14N-I01..I08 -> CAN-I01..I14 e CAN-E001..E027
    let mapping = &binding["invariant_and_error_mapping"];
    let hw_map = mapping["hw_c14n_to_can_invariants"]
        .as_array()
        .expect("hw_c14n_to_can_invariants");
    assert_eq!(hw_map.len(), 8);
    let mut mapped_targets = BTreeSet::new();
    for (idx, item) in hw_map.iter().enumerate() {
        let expected_src = format!("HW-C14N-I{:02}", idx + 1);
        assert_eq!(item["source_id"].as_str(), Some(expected_src.as_str()));
        let targets = item["target_ids"].as_array().expect("target_ids");
        assert!(!targets.is_empty());
        for t in targets {
            mapped_targets.insert(t.as_str().expect("target str").to_string());
        }
    }
    let expected_can_invs: BTreeSet<String> = (1..=14).map(|i| format!("CAN-I{i:02}")).collect();
    assert_eq!(mapped_targets, expected_can_invs);

    let can_invs = mapping["can_invariants"]
        .as_array()
        .expect("can_invariants");
    assert_eq!(can_invs.len(), 14);
    for (idx, inv) in can_invs.iter().enumerate() {
        let expected_id = format!("CAN-I{:02}", idx + 1);
        assert_eq!(inv["id"].as_str(), Some(expected_id.as_str()));
    }

    let can_errors = mapping["can_error_codes"]
        .as_array()
        .expect("can_error_codes");
    assert_eq!(can_errors.len(), 27);
    for (idx, err) in can_errors.iter().enumerate() {
        let expected_code = format!("CAN-E{:03}", idx + 1);
        assert_eq!(err["code"].as_str(), Some(expected_code.as_str()));
        assert!(!err["legacy_code"].as_str().unwrap_or("").is_empty());
        let invs = err["invariants"].as_array().expect("error invariants");
        assert!(!invs.is_empty());
        for inv_id in invs {
            assert!(expected_can_invs.contains(inv_id.as_str().unwrap()));
        }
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
    assert_eq!(
        canonicalize_hardware_json(br#"{"neg_one":-1}"#, ArrayPolicy::empty()).unwrap_err(),
        "REJECTED_NEGATIVE_OR_NEG_ZERO"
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

    // 9. Validação comportamental em runtime: 9 domínios distintos + framing ARKHE:HARDWARE:SIGNATURE:V1 + Ed25519
    let mut distinct_9 = BTreeSet::new();
    for (_, dom_ascii) in EXPECTED_V02_DOMAINS {
        let d_hex = compute_hardware_v02_domain_digest(dom_ascii, &canon_signed)
            .expect("v0.2 domain digest");
        assert_ne!(d_hex, signed_jcs_sha);
        distinct_9.insert(d_hex);
    }
    assert_eq!(distinct_9.len(), 9);

    let partner_digest =
        compute_hardware_v02_domain_digest("ARKHE:HARDWARE:PARTNER_PACKAGE:V1", &canon_signed)
            .expect("partner digest");
    let pre_v1 = build_hardware_signature_v1_preimage(
        "hardware_partner_submitter",
        "key-hw-partner-01",
        "ED25519",
        "ARKHE:HARDWARE:PARTNER_PACKAGE:V1",
        &partner_digest,
        Some("ARKHE:HARDWARE:PARTNER_PACKAGE:V1"),
    )
    .expect("SIGNATURE:V1 preimage");
    assert!(pre_v1.starts_with(SIGNATURE_V1_MAGIC_NULL_TERMINATED));

    let (pk, sig) = sign_ed25519_preimage(&[0x77u8; 32], &pre_v1);
    verify_hardware_ed25519(&pk, &pre_v1, &sig).expect("Ed25519 SIGNATURE:V1 verify");

    assert_eq!(
        build_hardware_signature_v1_preimage(
            "hardware_partner_submitter",
            "key-hw-partner-01",
            "ED25519",
            "ARKHE:HARDWARE:INGESTION_RECEIPT:V1",
            &partner_digest,
            Some("ARKHE:HARDWARE:PARTNER_PACKAGE:V1"),
        )
        .unwrap_err(),
        "REJECTED_DIGEST_DOMAIN_CONFUSION"
    );
}
