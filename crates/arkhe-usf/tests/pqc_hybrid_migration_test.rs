//! Testes consumidores e de integração para a migração PQC pós-2027 em `arkhe-os`:
//! - Perfis criptográficos (`Ed25519Legacy`, `HybridEd25519MlDsa65`, `MlDsa65`) e rejeição
//!   fail-closed de contexto FIPS 204 vazio (`arkhe-os-core::pqc` + `arkhe-pqc-core`).
//! - Assinatura e verificação híbrida `Ed25519 + ML-DSA-65` aditiva em:
//!   - `arkhe-os-wormgraph::record` (`PqcSignedOutcomeReport`)
//!   - `arkhe-os-wormgraph::wal::recovery` (`PqcSignedRecoveryArtifact<RecoveryReport>`)
//!   - `arkhe-os-wormgraph::cll` (`Checkpoint`)
//!   - `arkhe-usf::canonical` (`AosPqcCoseSign1Envelope` / `sign_aos_cose_sign1_pqc`)
//! - Retrocompatibilidade estrita de leitura para registros históricos Gate G0 sob
//!   `LegacyCompatible` e rejeição fail-closed de `Ed25519` isolado sob `PqcStrictPost2028`.
//! - Handshake mTLS SPIFFE real em memória via `rustls` com KEM híbrido `X25519MLKEM768` / TLS 1.3
//!   e rejeição fail-closed de downgrade para grupos clássicos ou TLS < 1.3.

use std::sync::Arc;

use arkhe_os_core::pqc::{
    build_pqc_client_config, build_pqc_server_config, pqc_crypto_provider, sign_with_profile,
    validate_fips204_context, verify_negotiated_pqc_handshake, verify_with_policy, PqcError,
    PqcMtlsProfile, PqcPolicyMode, PqcSignatureProfile, PqcTlsMode,
};
use arkhe_os_wormgraph::cll::Checkpoint;
use arkhe_os_wormgraph::wal::{
    recover_with_context, sign_recovery_report_pqc, verify_legacy_recovery_report_with_policy,
    verify_recovery_report_pqc, RecoveryContext, RecoveryError,
};
use arkhe_os_wormgraph::{EffectState, MmrState, PqcSignedOutcomeReport, SignedOutcomeReport};
use arkhe_usf::{
    sign_aos_cose_sign1, sign_aos_cose_sign1_pqc, AosCborValue, AosConformanceError,
    AosPqcCoseSign1Envelope, DeterministicCbor, AOS_COSE_EXTERNAL_AAD,
};
use ed25519_dalek::{Signer, SigningKey};
use rustls::crypto::aws_lc_rs;
use rustls::{
    ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

// Fixtures DER sintéticos de teste (CA + servidor `localhost` + cliente SPIFFE), válidos de 2024 a 2040.
const TEST_CA_CERT_DER_HEX: &str = "3082018330820129a00302010202021000300a06082a8648ce3d04030230183116301406035504030c0d41726b68652054657374204341301e170d3234303130313030303030305a170d3430303130313030303030305a30183116301406035504030c0d41726b686520546573742043413059301306072a8648ce3d020106082a8648ce3d03010703420004f87a42a5ec471ca4056def836895e59796d176e48f89688c54bf643f53076b194161b930256546b9eb420dc33a973b61e609d06b3401c5827008e0dd507aff57a3633061300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e041604145346349bfb61bd80f7668297beaa4e7c905a14b0301f0603551d230418301680145346349bfb61bd80f7668297beaa4e7c905a14b0300a06082a8648ce3d04030203480030450220535e494746c84750f420af7114c1d7bd32d67409e0e3c2a5597e18f3b5431482022100ade08549f79f8a72075b910ec868a7c3022e0464353d7a2170872453e74fdc58";
const TEST_SRV_CERT_DER_HEX: &str = "308201c83082016fa00302010202021001300a06082a8648ce3d04030230183116301406035504030c0d41726b68652054657374204341301e170d3234303130313030303030305a170d3430303130313030303030305a30143112301006035504030c096c6f63616c686f73743059301306072a8648ce3d020106082a8648ce3d030107034200046352c4f0aecf24e63bf141b3e5af428496ed2566b5f2bd20bcce44b8e922f56b81b53d85e4dd39080be344bb737a7ee4130aceffa52bd840509bf074fcdf59baa381ac3081a930090603551d1304023000300b0603551d0f04040302078030130603551d25040c300a06082b06010505070301303a0603551d110433303182096c6f63616c686f737486247370696666653a2f2f61726b68652e746573742f6e732f7071632f73612f736572766572301d0603551d0e0416041411ccaf24c7020d94b05b76bdb48dd6f8ccedb50e301f0603551d230418301680145346349bfb61bd80f7668297beaa4e7c905a14b0300a06082a8648ce3d0403020347003044022038f57260f9894ca2f5be0ba85000341431db8e22abc659bb591a7ae57216422b02204fffe04402775092d16c5cc66c4d8a122ca5dc7c1c6b9d9bed700c40bb375331";
const TEST_SRV_KEY_DER_HEX: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420602a80c0db7872ae3c6e2006a097683fb53a4845d0377f365eff7f1f49daf781a144034200046352c4f0aecf24e63bf141b3e5af428496ed2566b5f2bd20bcce44b8e922f56b81b53d85e4dd39080be344bb737a7ee4130aceffa52bd840509bf074fcdf59ba";
const TEST_CLI_CERT_DER_HEX: &str = "308201c230820167a00302010202021002300a06082a8648ce3d04030230183116301406035504030c0d41726b68652054657374204341301e170d3234303130313030303030305a170d3430303130313030303030305a30173115301306035504030c0c61726b68652d636c69656e743059301306072a8648ce3d020106082a8648ce3d03010703420004f4f8ca6ce91d90b0a0a1ebbf1c267d9d8ae471bf4dd69549e178884d587675ec0e574371827a73c7a62076f150dbabf5bbbbacfaed8b523a32d0524804418df1a381a130819e30090603551d1304023000300b0603551d0f04040302078030130603551d25040c300a06082b06010505070302302f0603551d110428302686247370696666653a2f2f61726b68652e746573742f6e732f7071632f73612f636c69656e74301d0603551d0e041604142c837b192aa945849a3dcc4b71137b079f216da4301f0603551d230418301680145346349bfb61bd80f7668297beaa4e7c905a14b0300a06082a8648ce3d04030203490030460221009c1fd599b718e2d649fed9bc36557714b3b6cb4d568436bab71d049c9334fbd7022100df8e49327047a0a42f497ae1729b8055b96049df1100ae503203c874c6f30d26";
const TEST_CLI_KEY_DER_HEX: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b020101042081639c3437a94f61cb9920f409065919c0aa19720da242c4abfaa5024b8e26b0a14403420004f4f8ca6ce91d90b0a0a1ebbf1c267d9d8ae471bf4dd69549e178884d587675ec0e574371827a73c7a62076f150dbabf5bbbbacfaed8b523a32d0524804418df1";

fn decode_cert(hex_str: &str) -> CertificateDer<'static> {
    CertificateDer::from(hex::decode(hex_str).expect("hex de certificado válido"))
}

fn decode_key(hex_str: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        hex::decode(hex_str).expect("hex de chave privada válido"),
    ))
}

fn test_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(decode_cert(TEST_CA_CERT_DER_HEX))
        .expect("adicionar CA de teste");
    roots
}

fn run_in_memory_tls_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();

    for _ in 0..32 {
        c2s.clear();
        let _ = client.write_tls(&mut c2s);
        if !c2s.is_empty() {
            let mut slice = c2s.as_slice();
            let _ = server.read_tls(&mut slice);
            server.process_new_packets()?;
        }

        s2c.clear();
        let _ = server.write_tls(&mut s2c);
        if !s2c.is_empty() {
            let mut slice = s2c.as_slice();
            let _ = client.read_tls(&mut slice);
            client.process_new_packets()?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }

    Err(rustls::Error::General(
        "handshake TLS em memória não concluiu dentro do limite de rodadas".to_string(),
    ))
}

#[test]
fn pqc_core_hybrid_and_mldsa65_sign_verify_and_fail_closed_rules() {
    let ed_seed = [0x11u8; 32];
    let pqc_seed = [0x22u8; 32];
    let payload = b"arkhe-os-pqc-hybrid-core-payload-v1";
    let ctx = b"ARKHE/OS/CORE/PQC/v1";

    // Contexto FIPS 204 vazio ou longo demais deve falhar fechado.
    assert_eq!(
        validate_fips204_context(&[]),
        Err(PqcError::EmptyFips204Context)
    );
    assert!(matches!(
        validate_fips204_context(&[0xAA; 256]),
        Err(PqcError::ContextTooLong {
            max: 255,
            actual: 256
        })
    ));
    assert_eq!(
        sign_with_profile(
            PqcSignatureProfile::HybridEd25519MlDsa65,
            PqcPolicyMode::PqcStrictPost2028,
            payload,
            Some(&[]),
            Some(&ed_seed),
            Some(&pqc_seed),
        ),
        Err(PqcError::EmptyFips204Context)
    );

    // Perfil híbrido Ed25519 + ML-DSA-65 passa sob política estrita pós-2028.
    let hybrid = sign_with_profile(
        PqcSignatureProfile::HybridEd25519MlDsa65,
        PqcPolicyMode::PqcStrictPost2028,
        payload,
        Some(ctx),
        Some(&ed_seed),
        Some(&pqc_seed),
    )
    .expect("assinatura híbrida deve suceder");
    verify_with_policy(&hybrid, PqcPolicyMode::PqcStrictPost2028, payload, ctx)
        .expect("verificação híbrida válida deve passar");

    // Adulteração da assinatura Ed25519 falha fechado.
    let mut bad_ed = hybrid.clone();
    bad_ed.ed25519_signature.as_mut().unwrap()[0] ^= 0xFF;
    assert!(matches!(
        verify_with_policy(&bad_ed, PqcPolicyMode::PqcStrictPost2028, payload, ctx),
        Err(PqcError::InvalidSignature {
            algorithm: "Ed25519",
            ..
        })
    ));

    // Adulteração da assinatura ML-DSA-65 falha fechado.
    let mut bad_pqc = hybrid.clone();
    bad_pqc.ml_dsa_65_signature.as_mut().unwrap()[0] ^= 0xFF;
    assert!(matches!(
        verify_with_policy(&bad_pqc, PqcPolicyMode::PqcStrictPost2028, payload, ctx),
        Err(PqcError::InvalidSignature {
            algorithm: "ML-DSA-65",
            ..
        })
    ));

    // Contexto FIPS 204 divergente falha fechado.
    assert_eq!(
        verify_with_policy(
            &hybrid,
            PqcPolicyMode::PqcStrictPost2028,
            payload,
            b"ARKHE/OTHER/CTX"
        ),
        Err(PqcError::Fips204ContextMismatch)
    );

    // Perfil ML-DSA-65 puro passa sob política estrita pós-2028.
    let mldsa = sign_with_profile(
        PqcSignatureProfile::MlDsa65,
        PqcPolicyMode::PqcStrictPost2028,
        payload,
        Some(ctx),
        None,
        Some(&pqc_seed),
    )
    .expect("assinatura ML-DSA-65 pura deve suceder");
    verify_with_policy(&mldsa, PqcPolicyMode::PqcStrictPost2028, payload, ctx)
        .expect("verificação ML-DSA-65 pura deve passar");

    // Ed25519 isolado é proibido em PqcStrictPost2028, mas aceito em LegacyCompatible (leitura histórica G0).
    assert_eq!(
        sign_with_profile(
            PqcSignatureProfile::Ed25519Legacy,
            PqcPolicyMode::PqcStrictPost2028,
            payload,
            None,
            Some(&ed_seed),
            None,
        ),
        Err(PqcError::Ed25519LegacyDisallowedPost2028 { operation: "sign" })
    );
    let legacy = sign_with_profile(
        PqcSignatureProfile::Ed25519Legacy,
        PqcPolicyMode::LegacyCompatible,
        payload,
        None,
        Some(&ed_seed),
        None,
    )
    .expect("legado G0 permitido em LegacyCompatible");
    verify_with_policy(&legacy, PqcPolicyMode::LegacyCompatible, payload, ctx)
        .expect("leitura histórica G0 deve passar em LegacyCompatible");
    assert_eq!(
        verify_with_policy(&legacy, PqcPolicyMode::PqcStrictPost2028, payload, ctx),
        Err(PqcError::Ed25519LegacyDisallowedPost2028 {
            operation: "verify"
        })
    );
}

#[test]
fn wormgraph_outcome_report_supports_hybrid_pqc_and_rejects_tampering_or_post2028_legacy() {
    let ed_seed = [0x31u8; 32];
    let pqc_seed = [0x32u8; 32];

    let hybrid = PqcSignedOutcomeReport::sign_hybrid(
        "eff-pqc-001",
        [0xAB; 32],
        "spiffe://arkhe.prod/ns/exec/sa/worker",
        "spiffe://arkhe.prod/ns/verify/sa/auditor",
        &ed_seed,
        &pqc_seed,
        EffectState::Completed,
        [0xCD; 32],
        Some("sha256:output-pqc".to_string()),
        1_700_000_001,
    )
    .expect("assinatura híbrida de OutcomeReport deve suceder");

    hybrid
        .verify_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .expect("OutcomeReport híbrido válido deve passar sob pqc_strict");

    // Adulteração da assinatura ML-DSA-65 falha fechado.
    let mut bad_mldsa = hybrid.clone();
    bad_mldsa
        .pqc_signature
        .ml_dsa_65_signature
        .as_mut()
        .unwrap()[17] ^= 0x01;
    assert!(bad_mldsa
        .verify_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .is_err());

    // Adulteração da assinatura Ed25519 falha fechado.
    let mut bad_ed = hybrid.clone();
    bad_ed.report.verifier_signature[0] ^= 0x80;
    assert!(bad_ed
        .verify_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .is_err());

    // Registro histórico Gate G0 (Ed25519 isolado): aceito em LegacyCompatible, rejeitado em PqcStrictPost2028.
    let ed_key = SigningKey::from_bytes(&ed_seed);
    let legacy_raw = SignedOutcomeReport::sign_with_key(
        "eff-g0-legacy",
        [0xAB; 32],
        "executor-g0",
        "verifier-g0",
        &ed_key,
        EffectState::Completed,
        [0xCD; 32],
        None,
        1_700_000_002,
    )
    .expect("assinatura Gate G0 legada");
    let legacy = PqcSignedOutcomeReport::from_legacy_g0(legacy_raw);
    legacy
        .verify_with_policy(PqcPolicyMode::LegacyCompatible)
        .expect("leitura histórica G0 deve passar em LegacyCompatible");
    assert!(legacy
        .verify_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .is_err());
}

#[test]
fn wormgraph_wal_recovery_report_supports_hybrid_pqc_and_rejects_post2028_legacy() {
    let dir = tempfile::tempdir().expect("tempdir WAL");
    let wal_path = dir.path().join("recovery.wal");
    let ed_seed = [0x41u8; 32];
    let pqc_seed = [0x42u8; 32];
    let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();

    let outcome = recover_with_context(
        &wal_path,
        RecoveryContext {
            boot_id: "boot-pqc-001".to_string(),
            signing_key_seed: Some(ed_seed),
            ..RecoveryContext::default()
        },
    )
    .expect("recuperação WAL deve suceder");

    // Verificação legada do RecoveryReport histórico Gate G0:
    verify_legacy_recovery_report_with_policy(
        &outcome.report,
        &ed_pk,
        PqcPolicyMode::LegacyCompatible,
    )
    .expect("RecoveryReport histórico G0 deve passar em LegacyCompatible");
    assert!(matches!(
        verify_legacy_recovery_report_with_policy(
            &outcome.report,
            &ed_pk,
            PqcPolicyMode::PqcStrictPost2028,
        ),
        Err(RecoveryError::PqcVerificationFailed { .. })
    ));

    // Envelope híbrido Ed25519 + ML-DSA-65 passa em PqcStrictPost2028.
    let signed_hybrid = sign_recovery_report_pqc(
        outcome.report.clone(),
        PqcSignatureProfile::HybridEd25519MlDsa65,
        PqcPolicyMode::PqcStrictPost2028,
        Some(&ed_seed),
        Some(&pqc_seed),
    )
    .expect("assinatura híbrida de RecoveryReport deve suceder");
    verify_recovery_report_pqc(&signed_hybrid, PqcPolicyMode::PqcStrictPost2028)
        .expect("verificação híbrida de RecoveryReport deve passar");

    // Adulteração de qualquer assinatura ou campo falha fechado.
    let mut bad_pqc = signed_hybrid.clone();
    bad_pqc.pqc_signature.ml_dsa_65_signature.as_mut().unwrap()[5] ^= 0xAA;
    assert!(verify_recovery_report_pqc(&bad_pqc, PqcPolicyMode::PqcStrictPost2028).is_err());

    let mut tampered_boot = signed_hybrid.clone();
    tampered_boot.artifact.boot_id = "boot-forjado".to_string();
    assert!(verify_recovery_report_pqc(&tampered_boot, PqcPolicyMode::PqcStrictPost2028).is_err());
}

#[test]
fn wormgraph_cll_checkpoint_supports_hybrid_pqc_and_backward_compatible_g0_read() {
    let mut mmr = MmrState::empty();
    mmr.append([0x10; 32]).unwrap();
    mmr.append([0x20; 32]).unwrap();

    let ed_seed = [0x51u8; 32];
    let pqc_seed = [0x52u8; 32];

    let mut hybrid_cp = Checkpoint::from_mmr("arkhe:cll:pqc", &mmr, 1_800_000_000);
    hybrid_cp
        .sign_hybrid(&ed_seed, &pqc_seed)
        .expect("assinatura híbrida de checkpoint CLL");
    assert!(hybrid_cp.verify_signature());
    hybrid_cp
        .verify_signature_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .expect("checkpoint CLL híbrido deve passar sob pqc_strict");

    // Adulteração da assinatura ML-DSA-65 falha fechado.
    let mut bad_pqc = hybrid_cp.clone();
    bad_pqc
        .pqc_signature
        .as_mut()
        .unwrap()
        .ml_dsa_65_signature
        .as_mut()
        .unwrap()[0] ^= 0x01;
    assert!(bad_pqc
        .verify_signature_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .is_err());

    // Adulteração da assinatura Ed25519 falha fechado.
    let mut bad_ed = hybrid_cp.clone();
    bad_ed.signature.as_mut().unwrap()[0] ^= 0x01;
    assert!(bad_ed
        .verify_signature_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .is_err());

    // Checkpoint histórico Gate G0 (Ed25519 isolado, sem campo pqc_signature no JSON):
    let ed_key = SigningKey::from_bytes(&ed_seed);
    let mut legacy_cp = Checkpoint::from_mmr("arkhe:cll:g0", &mmr, 1_700_000_000);
    let sig = ed_key.sign(&legacy_cp.signing_payload());
    legacy_cp.signature = Some(sig.to_bytes().to_vec());
    legacy_cp.public_key = Some(ed_key.verifying_key().to_bytes());

    let legacy_json = serde_json::to_string(&legacy_cp).expect("serializar checkpoint G0");
    assert!(
        !legacy_json.contains("pqc_signature"),
        "JSON legado G0 não deve emitir campo pqc_signature quando None"
    );
    let parsed_legacy: Checkpoint =
        serde_json::from_str(&legacy_json).expect("desserializar checkpoint G0");
    parsed_legacy
        .verify_signature_with_policy(PqcPolicyMode::LegacyCompatible)
        .expect("leitura histórica G0 deve passar em LegacyCompatible");
    assert_eq!(
        parsed_legacy.verify_signature_with_policy(PqcPolicyMode::PqcStrictPost2028),
        Err(PqcError::Ed25519LegacyDisallowedPost2028 {
            operation: "verify"
        })
    );
}

#[test]
fn usf_canonical_cose_sign1_supports_additive_hybrid_pqc_without_breaking_g0() {
    let ed_seed = [0x61u8; 32];
    let pqc_seed = [0x62u8; 32];
    let kid = b"arkhe-pqc-kid-001";
    let payload_det_cbor = AosCborValue::Map(vec![
        (1, AosCborValue::Text("capability-pqc-001".to_string())),
        (2, AosCborValue::Int(2028)),
    ])
    .encode_det_cbor()
    .expect("codificar payload DetCBOR");

    // Caminho aditivo híbrido Ed25519 + ML-DSA-65 passa sob PqcStrictPost2028.
    let hybrid_env = sign_aos_cose_sign1_pqc(
        PqcSignatureProfile::HybridEd25519MlDsa65,
        PqcPolicyMode::PqcStrictPost2028,
        Some(&ed_seed),
        Some(&pqc_seed),
        kid,
        &payload_det_cbor,
    )
    .expect("assinatura COSE_Sign1 híbrida PQC");
    hybrid_env
        .verify_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .expect("verificação COSE_Sign1 híbrida válida deve passar");

    // Adulteração da assinatura ML-DSA-65 falha fechado.
    let mut bad_pqc = hybrid_env.clone();
    bad_pqc.pqc_signature.ml_dsa_65_signature.as_mut().unwrap()[10] ^= 0xFF;
    assert!(bad_pqc
        .verify_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .is_err());

    // Adulteração da assinatura Ed25519 falha fechado.
    let mut bad_ed = hybrid_env.clone();
    bad_ed.base.signature[0] ^= 0xFF;
    assert!(bad_ed
        .verify_with_policy(PqcPolicyMode::PqcStrictPost2028)
        .is_err());

    // External AAD diferente falha fechado.
    assert!(hybrid_env
        .verify_with_policy_and_aad(PqcPolicyMode::PqcStrictPost2028, b"AOS-AUTH-001/v1")
        .is_err());
    hybrid_env
        .verify_with_policy_and_aad(PqcPolicyMode::PqcStrictPost2028, AOS_COSE_EXTERNAL_AAD)
        .expect("AAD canônico deve continuar passando");

    // Assinatura Ed25519 isolada sob PqcStrictPost2028 falha fechado.
    assert!(matches!(
        sign_aos_cose_sign1_pqc(
            PqcSignatureProfile::Ed25519Legacy,
            PqcPolicyMode::PqcStrictPost2028,
            Some(&ed_seed),
            None,
            kid,
            &payload_det_cbor,
        ),
        Err(AosConformanceError::PqcPolicyViolation { .. })
    ));

    // Envelope histórico Gate G0 (`sign_aos_cose_sign1`) continua 100% retrocompatível em LegacyCompatible
    // e falha fechado sob PqcStrictPost2028.
    let g0_base = sign_aos_cose_sign1(&ed_seed, kid, &payload_det_cbor)
        .expect("assinatura Gate G0 preservada");
    let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    let g0_wrapped = AosPqcCoseSign1Envelope::from_legacy_g0(g0_base, ed_pk);
    g0_wrapped
        .verify_with_policy(PqcPolicyMode::LegacyCompatible)
        .expect("leitura histórica Gate G0 deve passar em LegacyCompatible");
    assert!(matches!(
        g0_wrapped.verify_with_policy(PqcPolicyMode::PqcStrictPost2028),
        Err(AosConformanceError::PqcPolicyViolation { .. })
    ));
}

#[test]
fn mtls_spiffe_rustls_negotiates_x25519mlkem768_and_rejects_downgrade_fail_closed() {
    // 1. Validação de domínio SPIFFE e identidade mTLS obrigatória.
    let invalid_domain = PqcMtlsProfile::strict_spiffe("https://nao-e-spiffe");
    assert!(matches!(
        build_pqc_client_config(&invalid_domain, test_root_store(), None),
        Err(PqcError::InvalidSpiffeTrustDomain { .. })
    ));

    let strict_profile = PqcMtlsProfile::strict_spiffe("spiffe://arkhe.test");
    assert!(matches!(
        build_pqc_client_config(&strict_profile, test_root_store(), None),
        Err(PqcError::TlsConfigError { .. })
    ));
    assert!(matches!(
        build_pqc_server_config(
            &strict_profile,
            None,
            vec![decode_cert(TEST_SRV_CERT_DER_HEX)],
            decode_key(TEST_SRV_KEY_DER_HEX),
        ),
        Err(PqcError::TlsConfigError { .. })
    ));

    // Provedor estrito expõe exclusivamente X25519MLKEM768.
    let strict_provider = pqc_crypto_provider(PqcTlsMode::HybridPqcStrict);
    assert_eq!(strict_provider.kx_groups.len(), 1);
    assert_eq!(
        strict_provider.kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );

    // 2. Handshake mTLS real em memória: cliente PQC estrito <-> servidor PQC estrito.
    let client_cfg = Arc::new(
        build_pqc_client_config(
            &strict_profile,
            test_root_store(),
            Some((
                vec![decode_cert(TEST_CLI_CERT_DER_HEX)],
                decode_key(TEST_CLI_KEY_DER_HEX),
            )),
        )
        .expect("construir ClientConfig mTLS PQC"),
    );
    let server_cfg = Arc::new(
        build_pqc_server_config(
            &strict_profile,
            Some(test_root_store()),
            vec![decode_cert(TEST_SRV_CERT_DER_HEX)],
            decode_key(TEST_SRV_KEY_DER_HEX),
        )
        .expect("construir ServerConfig mTLS PQC"),
    );

    let mut client = ClientConnection::new(
        Arc::clone(&client_cfg),
        ServerName::try_from("localhost").unwrap(),
    )
    .expect("criar ClientConnection");
    let mut server =
        ServerConnection::new(Arc::clone(&server_cfg)).expect("criar ServerConnection");
    run_in_memory_tls_handshake(&mut client, &mut server)
        .expect("handshake mTLS X25519MLKEM768 deve completar com sucesso");

    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    let client_kx = client.negotiated_key_exchange_group().map(|g| g.name());
    let server_kx = server.negotiated_key_exchange_group().map(|g| g.name());
    assert_eq!(client_kx, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(server_kx, Some(NamedGroup::X25519MLKEM768));
    verify_negotiated_pqc_handshake(
        PqcTlsMode::HybridPqcStrict,
        client.protocol_version(),
        client_kx,
    )
    .expect("validador pós-handshake deve aprovar TLS 1.3 + X25519MLKEM768");

    // 3. Rejeição fail-closed de downgrade: servidor clássico-apenas (X25519/SECP256R1) vs cliente PQC estrito.
    let mut classical_provider = aws_lc_rs::default_provider();
    classical_provider.kx_groups =
        vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    let classical_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![decode_cert(TEST_SRV_CERT_DER_HEX)],
                decode_key(TEST_SRV_KEY_DER_HEX),
            )
            .unwrap(),
    );

    let mut strict_client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut classical_server = ServerConnection::new(classical_server_cfg).unwrap();
    let downgrade_res = run_in_memory_tls_handshake(&mut strict_client, &mut classical_server);
    assert!(
        downgrade_res.is_err(),
        "downgrade para servidor clássico (sem X25519MLKEM768) deve falhar fechado no handshake"
    );

    // 4. Validador pós-handshake rejeita TLS 1.2 e grupos clássicos em modo PQC estrito.
    assert!(matches!(
        verify_negotiated_pqc_handshake(
            PqcTlsMode::HybridPqcStrict,
            Some(ProtocolVersion::TLSv1_2),
            Some(NamedGroup::X25519MLKEM768),
        ),
        Err(PqcError::TlsDowngradeRejected {
            expected: "TLSv1.3",
            ..
        })
    ));
    assert!(matches!(
        verify_negotiated_pqc_handshake(
            PqcTlsMode::HybridPqcStrict,
            Some(ProtocolVersion::TLSv1_3),
            Some(NamedGroup::X25519),
        ),
        Err(PqcError::TlsDowngradeRejected {
            expected: "X25519MLKEM768",
            ..
        })
    ));
}
