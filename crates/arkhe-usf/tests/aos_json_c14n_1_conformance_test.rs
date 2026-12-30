//! Suíte de conformidade de consumidor para o perfil `AOS-JSON-C14N-1` (`C14N-V01..V08`,
//! `C14N-T01..T22`, `C14N-B01..B12`, preimage de 103 bytes, Extension Registry e perfis
//! criptográficos `ED25519`, `ML_DSA_65` e `HYBRID_ED25519_ML_DSA_65`).
//!
//! Guardrail 1 (teste consumidor que falha se deletado):
//! `crates/arkhe-usf/tests/aos_json_c14n_1_conformance_test.rs::rejects_non_nfc_and_matches_c14n_v01_v08_and_103b_preimage`

use std::path::PathBuf;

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
