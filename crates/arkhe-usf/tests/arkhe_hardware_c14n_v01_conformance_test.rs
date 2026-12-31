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
use serde_json::Value;
use unicode_normalization::is_nfc;
use usf_contracts::canon::sha256_bytes_hex;

const PROFILE_REL_PATH: &str = "docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json";
const PARENT_PROFILE_REL_PATH: &str = "docs/contracts/AOS-JSON-C14N-1-PROFILE.json";
const SIG_MAGIC_NULL_TERMINATED: &[u8] = b"ARKHE:HARDWARE:SIG:V1\0";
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
