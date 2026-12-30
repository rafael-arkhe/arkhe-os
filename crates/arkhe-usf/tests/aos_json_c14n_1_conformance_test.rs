//! Suíte de conformidade de consumidor para o perfil `AOS-JSON-C14N-1` (`C14N-V01..V08`,
//! `C14N-T01..T22`, `C14N-B01..B12`, preimage de 103 bytes, Extension Registry e perfis
//! criptográficos `ED25519`, `ML_DSA_65` e `HYBRID_ED25519_ML_DSA_65`).
//!
//! Guardrail 1 (teste consumidor que falha se deletado):
//! `crates/arkhe-usf/tests/aos_json_c14n_1_conformance_test.rs::rejects_non_nfc_and_matches_c14n_v01_v08_and_103b_preimage`

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use arkhe_usf::canonical::{
    aos_json_c14n_1_runtime_unicode_version, build_aos_ucf_signature_preimage,
    build_aos_ucf_signature_preimage_custom,
    canonicalize_aos_json_c14n_1 as canonical_aos_json_c14n_1,
    canonicalize_aos_json_c14n_1_with_array_policies as canonical_aos_json_c14n_1_with_array_policies,
    compute_aos_json_c14n_1_nfc_table_digest, format_unicode_version, sha256_aos_json_c14n_1_hex,
    validate_aos_json_c14n_1_profile, AosJsonArrayPolicy,
    AosJsonC14nError as CanonicalAosJsonC14nError, AOS_JSON_C14N_1_NFC_TABLE_SCALAR_COUNT,
    AOS_JSON_C14N_1_NFC_TABLE_SHA256, AOS_JSON_C14N_1_RUST_UNICODE_VERSION,
};
use ed25519_dalek::{Signer, SigningKey};

use arkhe_usf::aos_json_c14n_1::{
    build_signature_preimage, canonicalize_aos_json_c14n_1, cmp_rfc8785_utf16,
    is_valid_extension_namespace, parse_aos_json_c14n_1_bytes, sign_ed25519_preimage,
    sign_ml_dsa_65_preimage, validate_aos_json_c14n_1_profile_contract, verify_ed25519_preimage,
    verify_hybrid_preimage, verify_ml_dsa_65_preimage, AosJsonC14nError, AosUcfExtensionRegistry,
    ArrayPolicy, ArraySemantics, CanonicalizeOptions, SignatureProfile,
    AOS_JSON_C14N_1_REF_PREIMAGE_103B_SHA256, AOS_JSON_C14N_1_SAFE_UINT_MAX,
    AOS_JSON_C14N_1_UNICODE_VERSION, AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION,
    AOS_UCF_ADAPTER_MANIFEST_DOMAIN,
};
use arkhe_usf::canonical::canonicalize_jcs_str;
use usf_contracts::canon::sha256_bytes_hex;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("raiz do repositório")
        .to_path_buf()
}

/// Guardrail 1 — Teste consumidor obrigatório que verifica:
/// - rejeição fail-closed de strings não-NFC (`REJECTED_NON_NFC_STRING`);
/// - reprodução byte-a-byte e SHA-256 de todos os vetores `C14N-V01..C14N-V08`;
/// - construção exata do preimage binário de 103 bytes (`SHA-256 = cca18e5dc552277ff5770eccaa3a3d87229006c698d8ab76466fece4e1565d6e`);
/// - preservação de `USF-CANON-1` (`canonical.rs`) sem regressão para consumidores legados.
#[test]
fn rejects_non_nfc_and_matches_c14n_v01_v08_and_103b_preimage() {
    assert_eq!(unicode_normalization::UNICODE_VERSION, (18, 0, 0));
    assert_eq!(AOS_JSON_C14N_1_UNICODE_VERSION, (18, 0, 0));

    let base_opts = CanonicalizeOptions::default();

    // C14N-V01 — objeto vazio
    let v01 = canonicalize_aos_json_c14n_1(b"{}", &base_opts).expect("C14N-V01");
    assert_eq!(v01.bytes, b"{}");
    assert_eq!(hex::encode(&v01.bytes), "7b7d");
    assert_eq!(
        v01.sha256_hex,
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );

    // C14N-V02 — ordenação de propriedades
    let v02 = canonicalize_aos_json_c14n_1(br#"{"b":2,"a":1}"#, &base_opts).expect("C14N-V02");
    assert_eq!(v02.utf8, r#"{"a":1,"b":2}"#);
    assert_eq!(hex::encode(&v02.bytes), "7b2261223a312c2262223a327d");
    assert_eq!(
        v02.sha256_hex,
        "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
    );

    // C14N-V03 — escape de newline
    let v03 = canonicalize_aos_json_c14n_1(br#"{"s":"a\nb"}"#, &base_opts).expect("C14N-V03");
    assert_eq!(v03.utf8, r#"{"s":"a\nb"}"#);
    assert_eq!(
        v03.sha256_hex,
        "539d05783bcaa18932974451c64e9489fa08792d632859fd746379bbec1d8db7"
    );

    // C14N-V04 — NFC válido (U+00E9) vs inválido (U+0065 U+0301)
    let v04 = canonicalize_aos_json_c14n_1("{\"s\":\"\u{00E9}\"}".as_bytes(), &base_opts)
        .expect("C14N-V04 NFC");
    assert_eq!(hex::encode(&v04.bytes), "7b2273223a22c3a9227d");
    assert_eq!(
        v04.sha256_hex,
        "86028b41ba792eaf82aa26a45b218f6734f7f1096a86f1746c8296e088a0ccb4"
    );

    let v04_invalid_raw = "{\"s\":\"e\u{0301}\"}";
    let err_v04 = canonicalize_aos_json_c14n_1(v04_invalid_raw.as_bytes(), &base_opts)
        .expect_err("C14N-V04 não-NFC deve ser rejeitado fail-closed");
    assert!(
        matches!(err_v04, AosJsonC14nError::RejectedNonNfcString { .. }),
        "esperado RejectedNonNfcString, recebido {err_v04:?}"
    );
    assert!(err_v04.to_string().contains("REJECTED_NON_NFC_STRING"));

    // Também rejeita não-NFC fornecido via escape JSON \u0301
    let err_v04_esc = canonicalize_aos_json_c14n_1(br#"{"s":"e\u0301"}"#, &base_opts)
        .expect_err("escape \\u0301 não-NFC deve ser rejeitado fail-closed");
    assert!(matches!(
        err_v04_esc,
        AosJsonC14nError::RejectedNonNfcString { .. }
    ));

    // Isolamento: USF-CANON-1 (canonical.rs) continua auto-normalizando NFC para consumidores legados.
    let legacy = canonicalize_jcs_str(v04_invalid_raw)
        .expect("USF-CANON-1 legado deve continuar auto-normalizando NFC");
    assert_eq!(legacy, "{\"s\":\"\u{00E9}\"}");

    // C14N-V05 — array conjunto de strings
    let v05_opts = CanonicalizeOptions {
        array_policy: ArrayPolicy::empty().with_rule("/ids", ArraySemantics::SetStrings),
        ..CanonicalizeOptions::default()
    };
    let v05 = canonicalize_aos_json_c14n_1(br#"{"ids":["B","A"]}"#, &v05_opts).expect("C14N-V05");
    assert_eq!(v05.utf8, r#"{"ids":["A","B"]}"#);
    assert_eq!(
        v05.sha256_hex,
        "c35364d227c1f3e1f976fa5077dce6d38fc3ab5f2be293485aab529f950dba9c"
    );

    // C14N-V06 — array ordenado (sequência preserva ordem)
    let v06_opts = CanonicalizeOptions {
        array_policy: ArrayPolicy::empty().with_rule("/sequence", ArraySemantics::Sequence),
        ..CanonicalizeOptions::default()
    };
    let v06 = canonicalize_aos_json_c14n_1(br#"{"sequence":[2,1]}"#, &v06_opts).expect("C14N-V06");
    assert_eq!(v06.utf8, r#"{"sequence":[2,1]}"#);
    assert_eq!(
        v06.sha256_hex,
        "830300dec8412c920ca4e80bcf596b48300bd996c8e65e488bc5cd06c452f6e9"
    );

    // C14N-V07 — objeto aninhado
    let v07 = canonicalize_aos_json_c14n_1(br#"{"b":0,"a":{"y":2,"x":1}}"#, &base_opts)
        .expect("C14N-V07");
    assert_eq!(v07.utf8, r#"{"a":{"x":1,"y":2},"b":0}"#);
    assert_eq!(
        v07.sha256_hex,
        "8811ec24d6d0715c5bad6ffd6ca6522c435b9f6ac891fcc5ebed5590b317e96b"
    );

    // C14N-V08 — ordenação de catálogo por chave `id`
    let v08_opts = CanonicalizeOptions {
        require_root_object: false,
        array_policy: ArrayPolicy::empty()
            .with_rule("", ArraySemantics::SetCatalogByKey("id".to_string())),
        ..CanonicalizeOptions::default()
    };
    let v08 =
        canonicalize_aos_json_c14n_1(br#"[{"id":"B"},{"id":"A"}]"#, &v08_opts).expect("C14N-V08");
    assert_eq!(v08.utf8, r#"[{"id":"A"},{"id":"B"}]"#);
    assert_eq!(
        v08.sha256_hex,
        "fea5c32c5f947bb4150f3ea467494291862a5f204e9f06d1efb3fe23645cefee"
    );

    // Preimage binário de 103 bytes sobre C14N-V01 + ED25519
    let preimage = build_signature_preimage(
        AOS_UCF_ADAPTER_MANIFEST_DOMAIN,
        SignatureProfile::Ed25519,
        AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION,
        &v01.sha256_bytes,
    )
    .expect("preimage de 103 bytes");
    assert_eq!(preimage.len(), 103);
    assert_eq!(
        hex::encode(&preimage),
        "414f532d5349472d505245494d4147452d563100002141524b48452d4f533a414f532d5543462d414441505445522d4d414e49464553540007454432353531390005302e312e3044136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
    assert_eq!(
        sha256_bytes_hex(&preimage),
        AOS_JSON_C14N_1_REF_PREIMAGE_103B_SHA256
    );
}

/// Cobre os testes adversariais `C14N-T01..C14N-T17` e `C14N-T21` de parsing,
/// números, arrays, Unicode e extensões.
#[test]
fn enforces_adversarial_matrix_c14n_t01_to_t17_and_t21() {
    let base_opts = CanonicalizeOptions::default();

    // C14N-T01: JSON com whitespace diferente -> bytes canônicos iguais
    let t01_a = canonicalize_aos_json_c14n_1(b"{ \"a\" : 1 , \"b\" : 2 }", &base_opts).unwrap();
    let t01_b = canonicalize_aos_json_c14n_1(b"{\"a\":1,\"b\":2}", &base_opts).unwrap();
    assert_eq!(t01_a.bytes, t01_b.bytes);

    // C14N-T02: Propriedades em ordem diferente -> bytes canônicos iguais
    let t02 = canonicalize_aos_json_c14n_1(b"{\"b\":2,\"a\":1}", &base_opts).unwrap();
    assert_eq!(t02.bytes, t01_b.bytes);

    // C14N-T03: Propriedade duplicada após escape (\u0061 == 'a') -> rejeição
    let t03 =
        canonicalize_aos_json_c14n_1(br#"{"adapter_id":"A","\u0061dapter_id":"B"}"#, &base_opts)
            .expect_err("C14N-T03 duplicata após escape deve falhar");
    assert!(matches!(t03, AosJsonC14nError::RejectedDuplicateKey { .. }));

    // C14N-T04: Unicode fora de NFC em chave ou valor -> rejeição
    let t04 = canonicalize_aos_json_c14n_1("{\"e\u{0301}\":1}".as_bytes(), &base_opts)
        .expect_err("C14N-T04 chave não-NFC deve falhar");
    assert!(matches!(t04, AosJsonC14nError::RejectedNonNfcString { .. }));

    // C14N-T05: UTF-8 inválido e BOM UTF-8 -> rejeição
    let t05_utf8 = parse_aos_json_c14n_1_bytes(&[0x7B, 0xFF, 0x7D], true)
        .expect_err("C14N-T05 UTF-8 inválido deve falhar");
    assert!(matches!(t05_utf8, AosJsonC14nError::InvalidUtf8 { .. }));
    let t05_bom = parse_aos_json_c14n_1_bytes("\u{FEFF}{}".as_bytes(), true)
        .expect_err("BOM UTF-8 deve falhar");
    assert!(matches!(t05_bom, AosJsonC14nError::Utf8BomForbidden));

    // C14N-T06: Surrogate isolado -> rejeição
    let t06_high = canonicalize_aos_json_c14n_1(br#"{"s":"\uD800"}"#, &base_opts)
        .expect_err("C14N-T06 high surrogate isolado deve falhar");
    assert!(matches!(t06_high, AosJsonC14nError::LoneSurrogate { .. }));
    let t06_low = canonicalize_aos_json_c14n_1(br#"{"s":"\uDC00"}"#, &base_opts)
        .expect_err("C14N-T06 low surrogate isolado deve falhar");
    assert!(matches!(t06_low, AosJsonC14nError::LoneSurrogate { .. }));

    // C14N-T07: Inteiro além do limite (2^53) -> rejeição; 2^53 - 1 -> aceito
    let max_ok = format!(r#"{{"n":{AOS_JSON_C14N_1_SAFE_UINT_MAX}}}"#);
    assert!(canonicalize_aos_json_c14n_1(max_ok.as_bytes(), &base_opts).is_ok());
    let over_max = br#"{"n":9007199254740992}"#;
    let t07 =
        canonicalize_aos_json_c14n_1(over_max, &base_opts).expect_err("C14N-T07 2^53 deve falhar");
    assert!(matches!(
        t07,
        AosJsonC14nError::RejectedIntegerOutOfSafeRange { .. }
    ));

    // C14N-T08: Decimal 1.0 -> rejeição
    let t08 = canonicalize_aos_json_c14n_1(br#"{"n":1.0}"#, &base_opts)
        .expect_err("C14N-T08 1.0 deve falhar");
    assert!(matches!(
        t08,
        AosJsonC14nError::RejectedFloatOrExponent { .. }
    ));

    // C14N-T09: Notação exponencial 1e3 -> rejeição
    let t09 = canonicalize_aos_json_c14n_1(br#"{"n":1e3}"#, &base_opts)
        .expect_err("C14N-T09 1e3 deve falhar");
    assert!(matches!(
        t09,
        AosJsonC14nError::RejectedFloatOrExponent { .. }
    ));

    // C14N-T10: -0 e -1 e zero à esquerda 01 e NaN -> rejeição
    let t10_neg0 = canonicalize_aos_json_c14n_1(br#"{"n":-0}"#, &base_opts)
        .expect_err("C14N-T10 -0 deve falhar");
    assert!(matches!(
        t10_neg0,
        AosJsonC14nError::RejectedNegativeOrNegZero { .. }
    ));
    let t10_neg1 =
        canonicalize_aos_json_c14n_1(br#"{"n":-1}"#, &base_opts).expect_err("-1 deve falhar");
    assert!(matches!(
        t10_neg1,
        AosJsonC14nError::RejectedNegativeOrNegZero { .. }
    ));
    let t10_lead0 =
        canonicalize_aos_json_c14n_1(br#"{"n":01}"#, &base_opts).expect_err("01 deve falhar");
    assert!(matches!(
        t10_lead0,
        AosJsonC14nError::RejectedLeadingZeroNumber { .. }
    ));
    let t10_nan =
        canonicalize_aos_json_c14n_1(br#"{"n":NaN}"#, &base_opts).expect_err("NaN deve falhar");
    assert!(matches!(
        t10_nan,
        AosJsonC14nError::RejectedNonFiniteNumber { .. }
    ));

    // C14N-T11 / C14N-T12 / C14N-T13: arrays conjunto vs sequência e duplicata em conjunto
    let ucf_opts = CanonicalizeOptions {
        array_policy: ArrayPolicy::ucf_adapter_manifest_v02(),
        ..CanonicalizeOptions::default()
    };
    let set_a = canonicalize_aos_json_c14n_1(
        br#"{"identity_profiles":[{"identity_profile_id":"ID-1","evidence_refs":["https://b.example/2","https://a.example/1"]}]}"#,
        &ucf_opts,
    )
    .expect("C14N-B02 /identity_profiles/*/evidence_refs conjunto");
    let set_b = canonicalize_aos_json_c14n_1(
        br#"{"identity_profiles":[{"identity_profile_id":"ID-1","evidence_refs":["https://a.example/1","https://b.example/2"]}]}"#,
        &ucf_opts,
    )
    .expect("C14N-T11 ordem equivalente");
    assert_eq!(set_a.bytes, set_b.bytes);

    let seq_a = canonicalize_aos_json_c14n_1(
        br#"{"operation_catalog":[{"operation_id":"OP-1","side_effects":["WRITE","NOTIFY"]}]}"#,
        &ucf_opts,
    )
    .expect("C14N-T12 seq A");
    let seq_b = canonicalize_aos_json_c14n_1(
        br#"{"operation_catalog":[{"operation_id":"OP-1","side_effects":["NOTIFY","WRITE"]}]}"#,
        &ucf_opts,
    )
    .expect("C14N-T12 seq B");
    assert_ne!(seq_a.bytes, seq_b.bytes);

    let dup_set = canonicalize_aos_json_c14n_1(
        br#"{"adapter_identity":{"supported_platforms":["linux","windows","linux"]}}"#,
        &ucf_opts,
    )
    .expect_err("C14N-T13 duplicata em array conjunto deve falhar");
    assert!(matches!(
        dup_set,
        AosJsonC14nError::RejectedDuplicateSetMember { .. }
    ));

    // C14N-T14: objeto aninhado fora de ordem -> ordenação recursiva UTF-16
    assert_eq!(
        cmp_rfc8785_utf16("\u{E000}", "\u{10000}"),
        std::cmp::Ordering::Greater,
        "RFC 8785 ordena por unidades UTF-16: 0xE000 > 0xD800 (high surrogate de U+10000)"
    );

    // C14N-T17: 1 byte alterado -> digest diferente
    let mut altered = set_a.bytes.clone();
    altered[0] ^= 0x01;
    assert_ne!(sha256_bytes_hex(&altered), set_a.sha256_hex);

    // C14N-T21: envelope inserido no payload -> rejeição
    let t21 = canonicalize_aos_json_c14n_1(
        br#"{"manifest_id":"AOS-TEST","integrity":{"signature":"abc"}}"#,
        &base_opts,
    )
    .expect_err("C14N-T21 envelope dentro do payload deve falhar");
    assert!(matches!(
        t21,
        AosJsonC14nError::RejectedEnvelopeFieldInPayload { .. }
    ));
}

/// Valida o Extension Registry (`C14N-B03`, `C14N-T15`, `C14N-T16`, `EXT-001..EXT-012`)
/// e o arquivo `docs/contracts/AOS-JSON-C14N-1-PROFILE.json`.
#[test]
fn validates_contracts_and_extension_registry_fail_closed() {
    let root = repo_root();
    let profile_raw =
        std::fs::read_to_string(root.join("docs/contracts/AOS-JSON-C14N-1-PROFILE.json"))
            .expect("ler AOS-JSON-C14N-1-PROFILE.json");
    let _profile = validate_aos_json_c14n_1_profile_contract(&profile_raw)
        .expect("contrato AOS-JSON-C14N-1-PROFILE.json válido");

    let registry_raw =
        std::fs::read_to_string(root.join("docs/contracts/AOS-UCF-EXTENSION-REGISTRY.json"))
            .expect("ler AOS-UCF-EXTENSION-REGISTRY.json");
    let registry = AosUcfExtensionRegistry::from_json_str(&registry_raw)
        .expect("AOS-UCF-EXTENSION-REGISTRY.json válido");

    assert!(is_valid_extension_namespace(
        "org.arkhe.ucf.telemetry-binding"
    ));
    assert!(!is_valid_extension_namespace("single"));
    assert!(!is_valid_extension_namespace("Org.Arkhe"));

    let opts = CanonicalizeOptions {
        array_policy: ArrayPolicy::ucf_adapter_manifest_v02(),
        extension_registry: Some(registry),
        ..CanonicalizeOptions::default()
    };

    // EXT-001 / EXT-004 / C14N-T16: extensão registrada ordena metric_tags (set) e preserva pipeline_steps (sequence) e array não classificado (PRESERVE)
    let valid_ext = br#"{
        "extensions": {
            "org.arkhe.ucf.telemetry-binding": {
                "extension_version": "0.1.0",
                "schema_digest": "97a31ed0063ecdd57aca995c7f0bfb034cbf9fe509cb5d86396ec3beb62cb0b5",
                "data": {
                    "emitter_id": "EMITTER-1",
                    "metric_tags": ["z-tag", "a-tag"],
                    "pipeline_steps": ["step-2", "step-1"],
                    "unclassified_seq": ["b", "a"]
                }
            }
        }
    }"#;
    let out = canonicalize_aos_json_c14n_1(valid_ext, &opts).expect("extensão registrada válida");
    assert!(out.utf8.contains(r#""metric_tags":["a-tag","z-tag"]"#));
    assert!(out.utf8.contains(r#""pipeline_steps":["step-2","step-1"]"#));
    assert!(out.utf8.contains(r#""unclassified_seq":["b","a"]"#));

    // C14N-T15 / EXT-002: extensão não registrada -> rejeição
    let unregistered = br#"{
        "extensions": {
            "org.unknown.ext": {
                "extension_version": "0.1.0",
                "schema_digest": "97a31ed0063ecdd57aca995c7f0bfb034cbf9fe509cb5d86396ec3beb62cb0b5",
                "data": {}
            }
        }
    }"#;
    let err_unreg = canonicalize_aos_json_c14n_1(unregistered, &opts)
        .expect_err("extensão não registrada deve falhar");
    assert!(matches!(
        err_unreg,
        AosJsonC14nError::RejectedUnregisteredExtension { .. }
    ));

    // EXT-005: digest divergente -> rejeição
    let bad_digest = br#"{
        "extensions": {
            "org.arkhe.ucf.telemetry-binding": {
                "extension_version": "0.1.0",
                "schema_digest": "0000000000000000000000000000000000000000000000000000000000000000",
                "data": {}
            }
        }
    }"#;
    let err_dig = canonicalize_aos_json_c14n_1(bad_digest, &opts)
        .expect_err("digest divergente de extensão deve falhar");
    assert!(matches!(
        err_dig,
        AosJsonC14nError::RejectedExtensionSchemaDigestMismatch { .. }
    ));
}

/// Verifica os três perfis criptográficos (`ED25519`, `ML_DSA_65`, `HYBRID_ED25519_ML_DSA_65`)
/// e os testes adversariais `C14N-T18`, `C14N-T19`, `C14N-T20` e `CRY-001..CRY-008`.
#[test]
fn verifies_ed25519_ml_dsa_65_and_hybrid_profiles_fail_closed() {
    // CRY-001..CRY-006: enum fechado sem aliases ou variação de caixa
    assert_eq!(
        SignatureProfile::parse_strict("ED25519").unwrap(),
        SignatureProfile::Ed25519
    );
    assert_eq!(
        SignatureProfile::parse_strict("ML_DSA_65").unwrap(),
        SignatureProfile::MlDsa65
    );
    assert_eq!(
        SignatureProfile::parse_strict("HYBRID_ED25519_ML_DSA_65").unwrap(),
        SignatureProfile::HybridEd25519MlDsa65
    );
    assert!(SignatureProfile::parse_strict("ed25519").is_err());
    assert!(SignatureProfile::parse_strict("Ed25519").is_err());
    assert!(SignatureProfile::parse_strict("ML-DSA-65").is_err());

    let v01 = canonicalize_aos_json_c14n_1(b"{}", &CanonicalizeOptions::default()).unwrap();
    let ed_seed = [0x11u8; 32];
    let mldsa_seed = [0x22u8; 32];

    // 1. ED25519 sobre preimage de 103 bytes
    let preimage_ed = build_signature_preimage(
        AOS_UCF_ADAPTER_MANIFEST_DOMAIN,
        SignatureProfile::Ed25519,
        AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION,
        &v01.sha256_bytes,
    )
    .unwrap();
    assert_eq!(preimage_ed.len(), 103);
    let (ed_pk, ed_sig) = sign_ed25519_preimage(&ed_seed, &preimage_ed);
    assert_eq!(
        hex::encode(ed_pk),
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    );
    assert_eq!(
        hex::encode(ed_sig),
        "71dadcae102b88165559c9365788d8b62676281d646f6b7e4045a6adfe6f8872c5da5fa3051ec18e241a3b00fe0d0d9de9d6e6fcfefda45047f4b943e1c4a20a"
    );
    verify_ed25519_preimage(&ed_pk, &preimage_ed, &ed_sig).expect("ED25519 válido");

    // C14N-T18: assinatura verificada sob outro domínio -> rejeição
    let other_domain = build_signature_preimage(
        "ARKHE-OS:OTHER-DOMAIN",
        SignatureProfile::Ed25519,
        AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION,
        &v01.sha256_bytes,
    )
    .unwrap();
    assert!(verify_ed25519_preimage(&ed_pk, &other_domain, &ed_sig).is_err());

    // C14N-T19: assinatura verificada sob outra versão do contrato -> rejeição
    let other_version = build_signature_preimage(
        AOS_UCF_ADAPTER_MANIFEST_DOMAIN,
        SignatureProfile::Ed25519,
        "0.2.0",
        &v01.sha256_bytes,
    )
    .unwrap();
    assert!(verify_ed25519_preimage(&ed_pk, &other_version, &ed_sig).is_err());

    // 2. ML_DSA_65 sobre seu preimage (105 bytes)
    let preimage_mldsa = build_signature_preimage(
        AOS_UCF_ADAPTER_MANIFEST_DOMAIN,
        SignatureProfile::MlDsa65,
        AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION,
        &v01.sha256_bytes,
    )
    .unwrap();
    assert_eq!(preimage_mldsa.len(), 105);
    let (mldsa_pk, mldsa_sig) =
        sign_ml_dsa_65_preimage(&mldsa_seed, &preimage_mldsa).expect("assinar ML-DSA-65");
    assert_eq!(
        sha256_bytes_hex(&mldsa_pk),
        "c1f4a9647ca87f13ac5d2fb8cfaa4d3c40f89793171e13cd2130c1c44efbc19f"
    );
    assert_eq!(
        sha256_bytes_hex(&mldsa_sig),
        "fd81d5c654ed04c3dc4e7cdff4e893e10f8c6e69d1c154a7c02f75d04a86edfa"
    );
    verify_ml_dsa_65_preimage(&mldsa_pk, &preimage_mldsa, &mldsa_sig).expect("ML-DSA-65 válido");

    // 3. HYBRID_ED25519_ML_DSA_65 sobre seu preimage (120 bytes)
    let preimage_hybrid = build_signature_preimage(
        AOS_UCF_ADAPTER_MANIFEST_DOMAIN,
        SignatureProfile::HybridEd25519MlDsa65,
        AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION,
        &v01.sha256_bytes,
    )
    .unwrap();
    assert_eq!(preimage_hybrid.len(), 120);
    let (hyb_ed_pk, hyb_ed_sig) = sign_ed25519_preimage(&ed_seed, &preimage_hybrid);
    assert_eq!(
        hex::encode(hyb_ed_sig),
        "f3e3ebf086d8cce2a48040d7aab40e1465ff9db888fb40bc4b43ecda86fada3c9eecec5a7fcbe6f689c06ddd6e38f1c0c4e4d087f334e8ac52a547dba0c2de00"
    );
    let (hyb_mldsa_pk, hyb_mldsa_sig) =
        sign_ml_dsa_65_preimage(&mldsa_seed, &preimage_hybrid).expect("assinar híbrido ML-DSA-65");
    assert_eq!(
        sha256_bytes_hex(&hyb_mldsa_sig),
        "e678a27a01d9299240413b543f239ce2c7fa87b1c9465d3b032db390e788aeb1"
    );

    // CRY-008: ambas as assinaturas válidas -> aceito
    verify_hybrid_preimage(
        Some(&hyb_ed_pk),
        Some(&hyb_ed_sig),
        Some(&hyb_mldsa_pk),
        Some(&hyb_mldsa_sig),
        &preimage_hybrid,
    )
    .expect("perfil híbrido com ambas assinaturas válidas");

    // C14N-T20 / CRY-007: apenas uma assinatura válida -> rejeição obrigatória
    assert!(verify_hybrid_preimage(
        Some(&hyb_ed_pk),
        Some(&hyb_ed_sig),
        Some(&hyb_mldsa_pk),
        None,
        &preimage_hybrid,
    )
    .is_err());
    assert!(verify_hybrid_preimage(
        Some(&hyb_ed_pk),
        None,
        Some(&hyb_mldsa_pk),
        Some(&hyb_mldsa_sig),
        &preimage_hybrid,
    )
    .is_err());

    let mut bad_mldsa_sig = hyb_mldsa_sig.clone();
    bad_mldsa_sig[0] ^= 0xFF;
    assert!(verify_hybrid_preimage(
        Some(&hyb_ed_pk),
        Some(&hyb_ed_sig),
        Some(&hyb_mldsa_pk),
        Some(&bad_mldsa_sig),
        &preimage_hybrid,
    )
    .is_err());
}

// =============================================================================
// ADR-AOS-C14N-001: Pinagem Unicode, Digest NFC e Paridade Rust+Python (PR #500)
// =============================================================================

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
        matches!(
            err,
            CanonicalAosJsonC14nError::UnicodeVersionMismatch { .. }
        ),
        "esperado UnicodeVersionMismatch, obtido {err:?}"
    );

    let mut drifted_digest = profile.clone();
    drifted_digest["unicode_policy"]["nfc_tables_digest"]["sha256"] =
        serde_json::json!("0000000000000000000000000000000000000000000000000000000000000000");
    let err = validate_aos_json_c14n_1_profile(&drifted_digest)
        .expect_err("desvio no digest da tabela NFC deve ser rejeitado fail-closed");
    assert!(
        matches!(
            err,
            CanonicalAosJsonC14nError::NfcTableDigestMismatch { .. }
        ),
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
    let canonical = canonical_aos_json_c14n_1(valid_nfc.as_bytes())
        .expect("string NFC válida (C14N-V04) deve ser aceita");
    assert_eq!(hex::encode(&canonical), "7b2273223a22c3a9227d");
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&canonical),
        "86028b41ba792eaf82aa26a45b218f6734f7f1096a86f1746c8296e088a0ccb4"
    );

    // 5. C14N-V04 / C14N-T04 inválido (NFD: U+0065 U+0301) — REJEITAR, nunca normalizar.
    let invalid_nfd_value = "{\"s\":\"e\u{0301}\"}";
    let err = canonical_aos_json_c14n_1(invalid_nfd_value.as_bytes())
        .expect_err("valor NFD deve ser rejeitado sem auto-normalização");
    assert!(
        matches!(err, CanonicalAosJsonC14nError::RejectedNonNfcString { .. }),
        "esperado RejectedNonNfcString, obtido {err:?}"
    );
    assert!(err.to_string().contains("REJECTED_NON_NFC_STRING"));

    // 6. NFD em nome de chave e NFD codificado via escape \u0301 também devem ser rejeitados.
    let invalid_nfd_key = "{\"e\u{0301}\":1}";
    assert!(matches!(
        canonical_aos_json_c14n_1(invalid_nfd_key.as_bytes()),
        Err(CanonicalAosJsonC14nError::RejectedNonNfcString { .. })
    ));

    let invalid_nfd_escaped = r#"{"s":"e\u0301"}"#;
    assert!(matches!(
        canonical_aos_json_c14n_1(invalid_nfd_escaped.as_bytes()),
        Err(CanonicalAosJsonC14nError::RejectedNonNfcString { .. })
    ));
}

#[test]
fn reproduces_all_reference_vectors_v01_to_v08() {
    // C14N-V01
    let v01 = canonical_aos_json_c14n_1(b"{}").expect("C14N-V01");
    assert_eq!(v01, b"{}");
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v01),
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );

    // C14N-V02
    let v02 = canonical_aos_json_c14n_1(br#"{"b":2,"a":1}"#).expect("C14N-V02");
    assert_eq!(v02, br#"{"a":1,"b":2}"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v02),
        "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
    );

    // C14N-V03
    let v03 = canonical_aos_json_c14n_1(br#"{"s":"a\nb"}"#).expect("C14N-V03");
    assert_eq!(v03, br#"{"s":"a\nb"}"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v03),
        "539d05783bcaa18932974451c64e9489fa08792d632859fd746379bbec1d8db7"
    );

    // C14N-V04
    let v04 = canonical_aos_json_c14n_1("{\"s\":\"é\"}".as_bytes()).expect("C14N-V04");
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v04),
        "86028b41ba792eaf82aa26a45b218f6734f7f1096a86f1746c8296e088a0ccb4"
    );

    // C14N-V05 (array conjunto de strings)
    let mut set_policies = BTreeMap::new();
    set_policies.insert("/ids".to_string(), AosJsonArrayPolicy::SetOfStrings);
    let v05 = canonical_aos_json_c14n_1_with_array_policies(br#"{"ids":["B","A"]}"#, &set_policies)
        .expect("C14N-V05");
    assert_eq!(v05, br#"{"ids":["A","B"]}"#);
    assert_eq!(
        sha256_aos_json_c14n_1_hex(&v05),
        "c35364d227c1f3e1f976fa5077dce6d38fc3ab5f2be293485aab529f950dba9c"
    );

    // C14N-V06 (array sequência preserva ordem)
    let v06 = canonical_aos_json_c14n_1(br#"{"sequence":[2,1]}"#).expect("C14N-V06");
    assert_eq!(v06, br#"{"sequence":[2,1]}"#);

    // C14N-V07 (objeto aninhado)
    let v07 = canonical_aos_json_c14n_1(br#"{"b":0,"a":{"y":2,"x":1}}"#).expect("C14N-V07");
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
    let v08 = canonical_aos_json_c14n_1_with_array_policies(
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
    let a = canonical_aos_json_c14n_1(b" { \"b\" : 2 , \"a\" : 1 } \n").expect("T01a");
    let b = canonical_aos_json_c14n_1(b"{\"a\":1,\"b\":2}").expect("T01b");
    assert_eq!(a, b);

    // C14N-T03: propriedade duplicada após escape \u0061 -> rejeição.
    assert!(matches!(
        canonical_aos_json_c14n_1(br#"{"adapter_id":"A","\u0061dapter_id":"B"}"#),
        Err(CanonicalAosJsonC14nError::DuplicateKey { .. })
    ));

    // C14N-T05: UTF-8 inválido e BOM UTF-8 -> rejeição.
    assert!(matches!(
        canonical_aos_json_c14n_1(&[0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]),
        Err(CanonicalAosJsonC14nError::InvalidUtf8 { .. })
    ));
    assert!(matches!(
        canonical_aos_json_c14n_1(b"\xEF\xBB\xBF{}"),
        Err(CanonicalAosJsonC14nError::Utf8BomForbidden)
    ));

    // C14N-T06: surrogate isolado -> rejeição.
    assert!(matches!(
        canonical_aos_json_c14n_1(br#"{"s":"\uD800"}"#),
        Err(CanonicalAosJsonC14nError::InvalidUnicode { .. })
    ));
    assert!(matches!(
        canonical_aos_json_c14n_1(br#"{"s":"\uDC00"}"#),
        Err(CanonicalAosJsonC14nError::InvalidUnicode { .. })
    ));

    // C14N-T07..T10: domínio numérico estrito (0..=9007199254740991).
    assert!(canonical_aos_json_c14n_1(br#"{"n":0}"#).is_ok());
    assert!(canonical_aos_json_c14n_1(br#"{"n":9007199254740991}"#).is_ok());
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
                canonical_aos_json_c14n_1(invalid),
                Err(CanonicalAosJsonC14nError::InvalidNumericToken { .. })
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
    let dup_err = canonical_aos_json_c14n_1_with_array_policies(
        br#"{"supported_platforms":["linux","windows","linux"]}"#,
        &policies,
    )
    .expect_err("duplicata em conjunto deve falhar");
    assert!(matches!(
        dup_err,
        CanonicalAosJsonC14nError::RejectedDuplicateSetMember { .. }
    ));

    // Wildcard pointer matching (/operation_catalog/*/resource_ids).
    let mut wildcard_policies = BTreeMap::new();
    wildcard_policies.insert(
        "/operation_catalog/*/resource_ids".to_string(),
        AosJsonArrayPolicy::SetOfStrings,
    );
    let nested = canonical_aos_json_c14n_1_with_array_policies(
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

fn inject_json_root_prefix(raw: &str, prefix: &str) -> String {
    let idx = raw
        .find('{')
        .expect("documento JSON de contrato deve iniciar com '{'");
    let mut out = String::with_capacity(raw.len() + prefix.len());
    out.push_str(&raw[..=idx]);
    out.push_str(prefix);
    out.push_str(&raw[idx + 1..]);
    out
}

/// Guardrail 1 — Testes consumidores negativos que falham sem o endurecimento de parsing JSON estrito:
/// 1. `AosUcfExtensionRegistry::from_json_str` deve rejeitar chave duplicada (direta ou via escape) e `NaN`;
/// 2. `validate_aos_json_c14n_1_profile_contract` deve rejeitar chave duplicada (direta ou via escape) e `NaN`;
/// 3. `tools/scripts/verify_aos_json_c14n_1.py` deve rejeitar chave duplicada e `NaN` ao ler perfil e registry;
/// 4. `scripts/verify_aos_core_conformance.py` deve passar sem regressão no repositório limpo e rejeitar
///    chave duplicada e `NaN` ao ler vetores e fixtures.
#[test]
fn rejects_duplicate_keys_and_nan_in_contract_loaders_and_verifiers() {
    let root = repo_root();
    let profile_path = root.join("docs/contracts/AOS-JSON-C14N-1-PROFILE.json");
    let registry_path = root.join("docs/contracts/AOS-UCF-EXTENSION-REGISTRY.json");
    let profile_raw =
        std::fs::read_to_string(&profile_path).expect("ler AOS-JSON-C14N-1-PROFILE.json");
    let registry_raw =
        std::fs::read_to_string(&registry_path).expect("ler AOS-UCF-EXTENSION-REGISTRY.json");

    // 1. Rust: AosUcfExtensionRegistry::from_json_str
    let reg_dup = inject_json_root_prefix(&registry_raw, r#""_dup":1,"_dup":2,"#);
    let err_reg_dup = AosUcfExtensionRegistry::from_json_str(&reg_dup)
        .expect_err("AosUcfExtensionRegistry::from_json_str deve rejeitar chave duplicada");
    assert!(
        matches!(err_reg_dup, AosJsonC14nError::RejectedDuplicateKey { .. }),
        "esperado RejectedDuplicateKey em AosUcfExtensionRegistry::from_json_str, obtido {err_reg_dup:?}"
    );

    let reg_dup_esc = inject_json_root_prefix(&registry_raw, r#""_dup":1,"\u005fdup":2,"#);
    let err_reg_dup_esc = AosUcfExtensionRegistry::from_json_str(&reg_dup_esc)
        .expect_err("AosUcfExtensionRegistry::from_json_str deve rejeitar duplicata após escape");
    assert!(
        matches!(
            err_reg_dup_esc,
            AosJsonC14nError::RejectedDuplicateKey { .. }
        ),
        "esperado RejectedDuplicateKey (escape) em AosUcfExtensionRegistry::from_json_str, obtido {err_reg_dup_esc:?}"
    );

    let reg_nan = inject_json_root_prefix(&registry_raw, r#""_nan_probe":NaN,"#);
    let err_reg_nan = AosUcfExtensionRegistry::from_json_str(&reg_nan)
        .expect_err("AosUcfExtensionRegistry::from_json_str deve rejeitar NaN");
    assert!(
        matches!(err_reg_nan, AosJsonC14nError::RejectedNonFiniteNumber { .. }),
        "esperado RejectedNonFiniteNumber em AosUcfExtensionRegistry::from_json_str, obtido {err_reg_nan:?}"
    );

    // 2. Rust: validate_aos_json_c14n_1_profile_contract
    let prof_dup = inject_json_root_prefix(&profile_raw, r#""_dup":1,"_dup":2,"#);
    let err_prof_dup = validate_aos_json_c14n_1_profile_contract(&prof_dup)
        .expect_err("validate_aos_json_c14n_1_profile_contract deve rejeitar chave duplicada");
    assert!(
        matches!(err_prof_dup, AosJsonC14nError::RejectedDuplicateKey { .. }),
        "esperado RejectedDuplicateKey em validate_aos_json_c14n_1_profile_contract, obtido {err_prof_dup:?}"
    );

    let prof_dup_esc = inject_json_root_prefix(&profile_raw, r#""_dup":1,"\u005fdup":2,"#);
    let err_prof_dup_esc = validate_aos_json_c14n_1_profile_contract(&prof_dup_esc).expect_err(
        "validate_aos_json_c14n_1_profile_contract deve rejeitar duplicata após escape",
    );
    assert!(
        matches!(
            err_prof_dup_esc,
            AosJsonC14nError::RejectedDuplicateKey { .. }
        ),
        "esperado RejectedDuplicateKey (escape) em validate_aos_json_c14n_1_profile_contract, obtido {err_prof_dup_esc:?}"
    );

    let prof_nan = inject_json_root_prefix(&profile_raw, r#""_nan_probe":NaN,"#);
    let err_prof_nan = validate_aos_json_c14n_1_profile_contract(&prof_nan)
        .expect_err("validate_aos_json_c14n_1_profile_contract deve rejeitar NaN");
    assert!(
        matches!(
            err_prof_nan,
            AosJsonC14nError::RejectedNonFiniteNumber { .. }
        ),
        "esperado RejectedNonFiniteNumber em validate_aos_json_c14n_1_profile_contract, obtido {err_prof_nan:?}"
    );

    // 3. Python: tools/scripts/verify_aos_json_c14n_1.py
    let c14n_cases: [(&str, &str, &str, &str); 4] = [
        (
            "profile_dup",
            "docs/contracts/AOS-JSON-C14N-1-PROFILE.json",
            r#""_dup":1,"_dup":2,"#,
            "REJECTED_DUPLICATE_KEY",
        ),
        (
            "profile_nan",
            "docs/contracts/AOS-JSON-C14N-1-PROFILE.json",
            r#""_nan_probe":NaN,"#,
            "REJECTED_NON_FINITE_NUMBER",
        ),
        (
            "registry_dup",
            "docs/contracts/AOS-UCF-EXTENSION-REGISTRY.json",
            r#""_dup":1,"_dup":2,"#,
            "REJECTED_DUPLICATE_KEY",
        ),
        (
            "registry_nan",
            "docs/contracts/AOS-UCF-EXTENSION-REGISTRY.json",
            r#""_nan_probe":NaN,"#,
            "REJECTED_NON_FINITE_NUMBER",
        ),
    ];

    let c14n_runner = r#"
import importlib.util, sys
from pathlib import Path

script_path = Path(sys.argv[1])
tmp_root = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("verify_aos_json_c14n_1", script_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
try:
    mod.verify_all(tmp_root)
except Exception as exc:
    print(f"REJECTED: {exc}", file=sys.stderr)
    raise SystemExit(1)
"#;

    let verify_c14n_script = root.join("tools/scripts/verify_aos_json_c14n_1.py");
    for (label, target_rel, prefix, expected_code) in c14n_cases {
        let tmp = tempfile::tempdir().expect("criar tempdir para verify_aos_json_c14n_1");
        let contracts_dir = tmp.path().join("docs/contracts");
        std::fs::create_dir_all(&contracts_dir).expect("criar docs/contracts temporário");
        std::fs::write(
            contracts_dir.join("AOS-JSON-C14N-1-PROFILE.json"),
            &profile_raw,
        )
        .expect("gravar profile temporário");
        std::fs::write(
            contracts_dir.join("AOS-UCF-EXTENSION-REGISTRY.json"),
            &registry_raw,
        )
        .expect("gravar registry temporário");

        let target_path = tmp.path().join(target_rel);
        let original = std::fs::read_to_string(&target_path).expect("ler alvo temporário");
        std::fs::write(&target_path, inject_json_root_prefix(&original, prefix))
            .expect("gravar alvo mutado");

        let out = Command::new("python3")
            .arg("-O")
            .arg("-c")
            .arg(c14n_runner)
            .arg(&verify_c14n_script)
            .arg(tmp.path())
            .output()
            .expect("executar verify_aos_json_c14n_1.py");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "verify_aos_json_c14n_1.py ({label}) aceitou entrada inválida (fail-open)"
        );
        assert!(
            stderr.contains(expected_code),
            "verify_aos_json_c14n_1.py ({label}) deveria reportar {expected_code}, stderr={stderr}"
        );
    }

    // 4. Python: scripts/verify_aos_core_conformance.py (regressão + negativos)
    let verify_core_script = root.join("scripts/verify_aos_core_conformance.py");
    let clean_core = Command::new("python3")
        .arg("-O")
        .arg(&verify_core_script)
        .arg("--repo-root")
        .arg(&root)
        .output()
        .expect("executar verify_aos_core_conformance.py no repositório limpo");
    assert!(
        clean_core.status.success(),
        "verify_aos_core_conformance.py falhou no repositório limpo: {}",
        String::from_utf8_lossy(&clean_core.stderr)
    );

    let core_files = [
        "docs/contracts/aos-core-v0.1.cddl",
        "docs/contracts/vectors/aos-cp-vectors-v0.1.json",
        "docs/contracts/fixtures/aos-cp-fixtures-v0.1.json",
        "docs/contracts/CONFORMANCE-REPORT-TEMPLATE.md",
        "crates/arkhe-usf/src/canonical.rs",
    ];
    let core_cases: [(&str, &str, &str, &str); 4] = [
        (
            "vectors_dup",
            "docs/contracts/vectors/aos-cp-vectors-v0.1.json",
            r#""_dup":1,"_dup":2,"#,
            "REJECTED_DUPLICATE_KEY",
        ),
        (
            "vectors_nan",
            "docs/contracts/vectors/aos-cp-vectors-v0.1.json",
            r#""_nan_probe":NaN,"#,
            "REJECTED_NON_FINITE_NUMBER",
        ),
        (
            "fixtures_dup",
            "docs/contracts/fixtures/aos-cp-fixtures-v0.1.json",
            r#""_dup":1,"_dup":2,"#,
            "REJECTED_DUPLICATE_KEY",
        ),
        (
            "fixtures_nan",
            "docs/contracts/fixtures/aos-cp-fixtures-v0.1.json",
            r#""_nan_probe":NaN,"#,
            "REJECTED_NON_FINITE_NUMBER",
        ),
    ];

    for (label, target_rel, prefix, expected_code) in core_cases {
        let tmp = tempfile::tempdir().expect("criar tempdir para verify_aos_core_conformance");
        for rel in core_files {
            let dst = tmp.path().join(rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).expect("criar diretórios temporários");
            }
            std::fs::copy(root.join(rel), &dst).expect("copiar artefato de conformidade");
        }

        let target_path = tmp.path().join(target_rel);
        let original = std::fs::read_to_string(&target_path).expect("ler artefato temporário");
        std::fs::write(&target_path, inject_json_root_prefix(&original, prefix))
            .expect("gravar artefato mutado");

        let out = Command::new("python3")
            .arg("-O")
            .arg(&verify_core_script)
            .arg("--repo-root")
            .arg(tmp.path())
            .output()
            .expect("executar verify_aos_core_conformance.py");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "verify_aos_core_conformance.py ({label}) aceitou entrada inválida (fail-open)"
        );
        assert!(
            stderr.contains(expected_code),
            "verify_aos_core_conformance.py ({label}) deveria reportar {expected_code}, stderr={stderr}"
        );
    }
}
