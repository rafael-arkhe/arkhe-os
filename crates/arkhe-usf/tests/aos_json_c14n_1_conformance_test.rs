//! Suíte de testes de conformidade do perfil `AOS-JSON-C14N-1` (`ADR-AOS-C14N-001`).
//!
//! Guardrails mecânicos cobertos:
//! - `enforces_pinned_unicode_version_and_rejects_nfd` (`C14N-B01`, `C14N-I02`, `C14N-V04`, `C14N-T04`)
//! - Reprodução integral de `C14N-V01..V08` (`C14N-B02..B05`)
//! - Preimage binário de 103 bytes + Ed25519 + rejeição de domínio/versão (`C14N-B06..B09`, `C14N-T18..T19`)
//! - Suíte adversarial `C14N-T01..T17` (UTF-8, BOM, surrogates, inteiros, floats, `-0`, chaves duplicadas, arrays conjunto/sequência)
//! - Paridade cross-language Rust + Python (`C14N-B10`)

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use arkhe_usf::canonical::{
    aos_json_c14n_1_runtime_unicode_version, build_aos_ucf_signature_preimage,
    build_aos_ucf_signature_preimage_custom, canonicalize_aos_json_c14n_1,
    canonicalize_aos_json_c14n_1_with_array_policies, compute_aos_json_c14n_1_nfc_table_digest,
    format_unicode_version, sha256_aos_json_c14n_1_hex, validate_aos_json_c14n_1_profile,
    AosJsonArrayPolicy, AosJsonC14nError, AOS_JSON_C14N_1_NFC_TABLE_SCALAR_COUNT,
    AOS_JSON_C14N_1_NFC_TABLE_SHA256, AOS_JSON_C14N_1_RUST_UNICODE_VERSION,
};
use ed25519_dalek::{Signer, SigningKey};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("diretório crates/")
        .parent()
        .expect("raiz do repositório")
        .to_path_buf()
}

fn load_profile_json() -> serde_json::Value {
    let path = repo_root().join("docs/contracts/AOS-JSON-C14N-1-PROFILE.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", path.display()));
    serde_json::from_str(&raw).expect("AOS-JSON-C14N-1-PROFILE.json deve ser JSON válido")
}

/// Guardrail mecânico obrigatório (`C14N-B01`, `C14N-I02`, `C14N-V04`, `C14N-T04`):
///
/// 1. Valida `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` contra a versão Unicode pinada
///    e o digest SHA-256 das tabelas NFC em tempo de execução (fail-closed em qualquer desvio).
/// 2. Confirma que `crates/arkhe-usf/Cargo.toml` fixa `unicode-normalization` com pinagem exata (`=`).
/// 3. Aceita `C14N-V04` em NFC (`é` = U+00E9) com digest exato.
/// 4. Rejeita *fail-closed* entradas NFD (`e` + U+0301) em valores, chaves e escapes `\u0301`
///    sem auto-normalização silenciosa.
#[test]
fn enforces_pinned_unicode_version_and_rejects_nfd() {
    let profile = load_profile_json();

    // 1. Contrato ADR/perfil deve validar contra a tabela NFC e a versão pinada do runtime.
    validate_aos_json_c14n_1_profile(&profile)
        .expect("AOS-JSON-C14N-1-PROFILE.json deve validar contra o runtime pinado");

    assert_eq!(
        aos_json_c14n_1_runtime_unicode_version(),
        AOS_JSON_C14N_1_RUST_UNICODE_VERSION,
        "versão Unicode embutida em unicode-normalization deve corresponder à pinagem declarada"
    );
    let (count, digest) = compute_aos_json_c14n_1_nfc_table_digest();
    assert_eq!(count, AOS_JSON_C14N_1_NFC_TABLE_SCALAR_COUNT);
    assert_eq!(digest, AOS_JSON_C14N_1_NFC_TABLE_SHA256);

    // 2. Fail-closed: qualquer desvio na versão Unicode ou no digest da tabela NFC deve falhar.
    let mut drifted_version = profile.clone();
    drifted_version["unicode_version"] = serde_json::json!("99.0.0");
    let err = validate_aos_json_c14n_1_profile(&drifted_version)
        .expect_err("desvio de unicode_version deve ser rejeitado fail-closed");
    assert!(
        matches!(err, AosJsonC14nError::UnicodeVersionMismatch { .. }),
        "esperado UnicodeVersionMismatch, obtido {err:?}"
    );

    let mut drifted_digest = profile.clone();
    drifted_digest["unicode_policy"]["nfc_tables_digest"]["sha256"] =
        serde_json::json!("0000000000000000000000000000000000000000000000000000000000000000");
    let err = validate_aos_json_c14n_1_profile(&drifted_digest)
        .expect_err("desvio no digest da tabela NFC deve ser rejeitado fail-closed");
    assert!(
        matches!(err, AosJsonC14nError::NfcTableDigestMismatch { .. }),
        "esperado NfcTableDigestMismatch, obtido {err:?}"
    );

    // 3. Guardrail de manifesto: proibido manter unicode-normalization sem pinagem exata ('=').
    let cargo_toml_path = repo_root().join("crates/arkhe-usf/Cargo.toml");
    let cargo_toml =
        std::fs::read_to_string(&cargo_toml_path).expect("ler crates/arkhe-usf/Cargo.toml");
    assert!(
        cargo_toml.contains("unicode-normalization = \"=0.1.26\""),
        "crates/arkhe-usf/Cargo.toml deve pinar unicode-normalization com '=' explícito"
    );
    assert!(
        !cargo_toml.contains("unicode-normalization = \"0.1\""),
        "crates/arkhe-usf/Cargo.toml não pode manter unicode-normalization sem pinagem exata"
    );

    // 4. C14N-V04 válido (NFC: U+00E9).
    let valid_nfc = "{\"s\":\"\u{00E9}\"}";
    let canonical = canonicalize_aos_json_c14n_1(valid_nfc.as_bytes())
        .expect("string NFC válida (C14N-V04) deve ser aceita");
    assert_eq!(hex::encode(&canonical), "7b2273223a22c3a9227d");
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&canonical),
        "86028b41ba792eaf82aa26a45b218f6734f7f1096a86f1746c8296e088a0ccb4"
    );

    // 5. C14N-V04 / C14N-T04 inválido (NFD: U+0065 U+0301) — REJEITAR, nunca normalizar.
    let invalid_nfd_value = "{\"s\":\"e\u{0301}\"}";
    let err = canonicalize_aos_json_c14n_1(invalid_nfd_value.as_bytes())
        .expect_err("valor NFD deve ser rejeitado sem auto-normalização");
    assert!(
        matches!(err, AosJsonC14nError::RejectedNonNfcString { .. }),
        "esperado RejectedNonNfcString, obtido {err:?}"
    );
    assert!(err.to_string().contains("REJECTED_NON_NFC_STRING"));

    // 6. NFD em nome de chave e NFD codificado via escape \u0301 também devem ser rejeitados.
    let invalid_nfd_key = "{\"e\u{0301}\":1}";
    assert!(matches!(
        canonicalize_aos_json_c14n_1(invalid_nfd_key.as_bytes()),
        Err(AosJsonC14nError::RejectedNonNfcString { .. })
    ));

    let invalid_nfd_escaped = r#"{"s":"e\u0301"}"#;
    assert!(matches!(
        canonicalize_aos_json_c14n_1(invalid_nfd_escaped.as_bytes()),
        Err(AosJsonC14nError::RejectedNonNfcString { .. })
    ));
}

#[test]
fn reproduces_all_reference_vectors_v01_to_v08() {
    // C14N-V01
    let v01 = canonicalize_aos_json_c14n_1(b"{}").expect("C14N-V01");
    assert_eq!(v01, b"{}");
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v01),
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );

    // C14N-V02
    let v02 = canonicalize_aos_json_c14n_1(br#"{"b":2,"a":1}"#).expect("C14N-V02");
    assert_eq!(v02, br#"{"a":1,"b":2}"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v02),
        "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
    );

    // C14N-V03
    let v03 = canonicalize_aos_json_c14n_1(br#"{"s":"a\nb"}"#).expect("C14N-V03");
    assert_eq!(v03, br#"{"s":"a\nb"}"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v03),
        "539d05783bcaa18932974451c64e9489fa08792d632859fd746379bbec1d8db7"
    );

    // C14N-V04
    let v04 = canonicalize_aos_json_c14n_1("{\"s\":\"é\"}".as_bytes()).expect("C14N-V04");
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v04),
        "86028b41ba792eaf82aa26a45b218f6734f7f1096a86f1746c8296e088a0ccb4"
    );

    // C14N-V05 (array conjunto de strings)
    let mut set_policies = BTreeMap::new();
    set_policies.insert("/ids".to_string(), AosJsonArrayPolicy::SetOfStrings);
    let v05 =
        canonicalize_aos_json_c14n_1_with_array_policies(br#"{"ids":["B","A"]}"#, &set_policies)
            .expect("C14N-V05");
    assert_eq!(v05, br#"{"ids":["A","B"]}"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v05),
        "c35364d227c1f3e1f976fa5077dce6d38fc3ab5f2be293485aab529f950dba9c"
    );

    // C14N-V06 (array sequência preserva ordem)
    let v06 = canonicalize_aos_json_c14n_1(br#"{"sequence":[2,1]}"#).expect("C14N-V06");
    assert_eq!(v06, br#"{"sequence":[2,1]}"#);

    // C14N-V07 (objeto aninhado)
    let v07 = canonicalize_aos_json_c14n_1(br#"{"b":0,"a":{"y":2,"x":1}}"#).expect("C14N-V07");
    assert_eq!(v07, br#"{"a":{"x":1,"y":2},"b":0}"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v07),
        "8811ec24d6d0715c5bad6ffd6ca6522c435b9f6ac891fcc5ebed5590b317e96b"
    );

    // C14N-V08 (ordenação de catálogo por chave id)
    let mut catalog_policies = BTreeMap::new();
    catalog_policies.insert(
        "".to_string(),
        AosJsonArrayPolicy::SetOfObjectsByKey("id".to_string()),
    );
    let v08 = canonicalize_aos_json_c14n_1_with_array_policies(
        br#"[{"id":"B"},{"id":"A"}]"#,
        &catalog_policies,
    )
    .expect("C14N-V08");
    assert_eq!(v08, br#"[{"id":"A"},{"id":"B"}]"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v08),
        "fea5c32c5f947bb4150f3ea467494291862a5f204e9f06d1efb3fe23645cefee"
    );
}

#[test]
fn reproduces_103_byte_signature_preimage_and_ed25519_verification() {
    let v01_digest_bytes: [u8; 32] =
        hex::decode("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
            .expect("hex V01")
            .try_into()
            .expect("32 bytes");

    let preimage = build_aos_ucf_signature_preimage("ED25519", &v01_digest_bytes)
        .expect("preimage de 103 bytes");
    assert_eq!(preimage.len(), 103);
    assert_eq!(
        hex::encode(&preimage),
        "414f532d5349472d505245494d4147452d563100002141524b48452d4f533a414f532d5543462d414441505445522d4d414e49464553540007454432353531390005302e312e3044136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&preimage),
        "cca18e5dc552277ff5770eccaa3a3d87229006c698d8ab76466fece4e1565d6e"
    );

    // PureEdDSA Ed25519 sobre o preimage de 103 bytes (C14N-B07).
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key.sign(&preimage);
    assert!(verifying_key.verify_strict(&preimage, &signature).is_ok());

    // C14N-T18: outro domínio deve falhar na verificação.
    let other_domain = build_aos_ucf_signature_preimage_custom(
        b"ARKHE-OS:OTHER-DOMAIN",
        "ED25519",
        b"0.1.0",
        &v01_digest_bytes,
    )
    .expect("outro domínio");
    assert!(verifying_key
        .verify_strict(&other_domain, &signature)
        .is_err());

    // C14N-T19: outra versão de contrato deve falhar na verificação.
    let other_version = build_aos_ucf_signature_preimage_custom(
        b"ARKHE-OS:AOS-UCF-ADAPTER-MANIFEST",
        "ED25519",
        b"0.2.0",
        &v01_digest_bytes,
    )
    .expect("outra versão");
    assert!(verifying_key
        .verify_strict(&other_version, &signature)
        .is_err());
}

#[test]
fn enforces_adversarial_c14n_invariants() {
    // C14N-T01: whitespace diferente -> bytes canônicos iguais.
    let a = canonicalize_aos_json_c14n_1(b" { \"b\" : 2 , \"a\" : 1 } \n").expect("T01a");
    let b = canonicalize_aos_json_c14n_1(b"{\"a\":1,\"b\":2}").expect("T01b");
    assert_eq!(a, b);

    // C14N-T03: propriedade duplicada após escape \u0061 -> rejeição.
    assert!(matches!(
        canonicalize_aos_json_c14n_1(br#"{"adapter_id":"A","\u0061dapter_id":"B"}"#),
        Err(AosJsonC14nError::DuplicateKey { .. })
    ));

    // C14N-T05: UTF-8 inválido e BOM UTF-8 -> rejeição.
    assert!(matches!(
        canonicalize_aos_json_c14n_1(&[0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]),
        Err(AosJsonC14nError::InvalidUtf8 { .. })
    ));
    assert!(matches!(
        canonicalize_aos_json_c14n_1(b"\xEF\xBB\xBF{}"),
        Err(AosJsonC14nError::Utf8BomForbidden)
    ));

    // C14N-T06: surrogate isolado -> rejeição.
    assert!(matches!(
        canonicalize_aos_json_c14n_1(br#"{"s":"\uD800"}"#),
        Err(AosJsonC14nError::InvalidUnicode { .. })
    ));
    assert!(matches!(
        canonicalize_aos_json_c14n_1(br#"{"s":"\uDC00"}"#),
        Err(AosJsonC14nError::InvalidUnicode { .. })
    ));

    // C14N-T07..T10: domínio numérico estrito (0..=9007199254740991).
    assert!(canonicalize_aos_json_c14n_1(br#"{"n":0}"#).is_ok());
    assert!(canonicalize_aos_json_c14n_1(br#"{"n":9007199254740991}"#).is_ok());
    for invalid in [
        br#"{"n":9007199254740992}"#.as_slice(),
        br#"{"n":1.0}"#.as_slice(),
        br#"{"n":1e3}"#.as_slice(),
        br#"{"n":-0}"#.as_slice(),
        br#"{"n":-1}"#.as_slice(),
        br#"{"n":01}"#.as_slice(),
        br#"{"n":NaN}"#.as_slice(),
        br#"{"n":Infinity}"#.as_slice(),
    ] {
        assert!(
            matches!(
                canonicalize_aos_json_c14n_1(invalid),
                Err(AosJsonC14nError::InvalidNumericToken { .. })
            ),
            "entrada numérica inválida deveria falhar: {:?}",
            std::str::from_utf8(invalid)
        );
    }

    // C14N-T13: duplicata em array conjunto -> REJECTED_DUPLICATE_SET_MEMBER.
    let mut policies = BTreeMap::new();
    policies.insert(
        "/supported_platforms".to_string(),
        AosJsonArrayPolicy::SetOfStrings,
    );
    let dup_err = canonicalize_aos_json_c14n_1_with_array_policies(
        br#"{"supported_platforms":["linux","windows","linux"]}"#,
        &policies,
    )
    .expect_err("duplicata em conjunto deve falhar");
    assert!(matches!(
        dup_err,
        AosJsonC14nError::RejectedDuplicateSetMember { .. }
    ));

    // Wildcard pointer matching (/operation_catalog/*/resource_ids).
    let mut wildcard_policies = BTreeMap::new();
    wildcard_policies.insert(
        "/operation_catalog/*/resource_ids".to_string(),
        AosJsonArrayPolicy::SetOfStrings,
    );
    let nested = canonicalize_aos_json_c14n_1_with_array_policies(
        br#"{"operation_catalog":[{"resource_ids":["r2","r1"]}]}"#,
        &wildcard_policies,
    )
    .expect("wildcard pointer");
    assert_eq!(
        nested,
        br#"{"operation_catalog":[{"resource_ids":["r1","r2"]}]}"#
    );
}

/// Paridade cross-language Rust + Python (`C14N-B10`):
/// executa verificação independente em Python (`unicodedata` + `hashlib` + `json`)
/// e exige igualdade byte-a-byte no digest da tabela NFC, nos vetores `C14N-V01..V08`,
/// na rejeição de NFD e no preimage de 103 bytes.
#[test]
fn verifies_cross_language_rust_python_c14n_parity() {
    let py_script = r#"
import hashlib, json, sys, unicodedata

h = hashlib.sha256(b"ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1\x00")
count = 0
for cp in range(0x110000):
    if 0xD800 <= cp <= 0xDFFF:
        continue
    ch = chr(cp)
    nfc = unicodedata.normalize("NFC", ch)
    if nfc != ch:
        count += 1
        h.update(f"{cp:06X}:{nfc.encode('utf-8').hex()}\n".encode("ascii"))

nfd_sample = "e\u0301"
assert not unicodedata.is_normalized("NFC", nfd_sample)
assert unicodedata.is_normalized("NFC", "\u00e9")

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

v01 = b"{}"
v02 = b'{"a":1,"b":2}'
v03 = b'{"s":"a\\nb"}'
v04 = '{"s":"\u00e9"}'.encode("utf-8")
v05 = b'{"ids":["A","B"]}'
v07 = b'{"a":{"x":1,"y":2},"b":0}'
v08 = b'[{"id":"A"},{"id":"B"}]'

domain = b"ARKHE-OS:AOS-UCF-ADAPTER-MANIFEST"
sig_prof = b"ED25519"
contract_ver = b"0.1.0"
v01_digest = hashlib.sha256(v01).digest()
preimage = (
    b"AOS-SIG-PREIMAGE-V1\x00"
    + len(domain).to_bytes(2, "big") + domain
    + len(sig_prof).to_bytes(2, "big") + sig_prof
    + len(contract_ver).to_bytes(2, "big") + contract_ver
    + v01_digest
)

print(json.dumps({
    "python_unidata_version": unicodedata.unidata_version,
    "nfc_count": count,
    "nfc_sha256": h.hexdigest(),
    "v01": sha256_hex(v01),
    "v02": sha256_hex(v02),
    "v03": sha256_hex(v03),
    "v04": sha256_hex(v04),
    "v05": sha256_hex(v05),
    "v07": sha256_hex(v07),
    "v08": sha256_hex(v08),
    "preimage_len": len(preimage),
    "preimage_sha256": sha256_hex(preimage),
}))
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .output()
        .expect("executar python3 para verificação cross-language C14N-B10");
    assert!(
        output.status.success(),
        "python3 falhou: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let py: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("saída JSON do verificador Python");

    let (rust_count, rust_nfc_sha256) = compute_aos_json_c14n_1_nfc_table_digest();
    assert_eq!(
        py["nfc_count"].as_u64(),
        Some(rust_count as u64),
        "contagem NFC deve coincidir entre Rust ({}) e Python ({})",
        format_unicode_version(aos_json_c14n_1_runtime_unicode_version()),
        py["python_unidata_version"]
    );
    assert_eq!(
        py["nfc_sha256"].as_str(),
        Some(rust_nfc_sha256.as_str()),
        "digest SHA-256 da tabela NFC deve ser idêntico entre Rust e Python"
    );

    assert_eq!(
        py["v01"].as_str(),
        Some("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
    );
    assert_eq!(
        py["v02"].as_str(),
        Some("43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777")
    );
    assert_eq!(
        py["v03"].as_str(),
        Some("539d05783bcaa18932974451c64e9489fa08792d632859fd746379bbec1d8db7")
    );
    assert_eq!(
        py["v04"].as_str(),
        Some("86028b41ba792eaf82aa26a45b218f6734f7f1096a86f1746c8296e088a0ccb4")
    );
    assert_eq!(
        py["v05"].as_str(),
        Some("c35364d227c1f3e1f976fa5077dce6d38fc3ab5f2be293485aab529f950dba9c")
    );
    assert_eq!(
        py["v07"].as_str(),
        Some("8811ec24d6d0715c5bad6ffd6ca6522c435b9f6ac891fcc5ebed5590b317e96b")
    );
    assert_eq!(
        py["v08"].as_str(),
        Some("fea5c32c5f947bb4150f3ea467494291862a5f204e9f06d1efb3fe23645cefee")
    );
    assert_eq!(py["preimage_len"].as_u64(), Some(103));
    assert_eq!(
        py["preimage_sha256"].as_str(),
        Some("cca18e5dc552277ff5770eccaa3a3d87229006c698d8ab76466fece4e1565d6e")
    );
}
