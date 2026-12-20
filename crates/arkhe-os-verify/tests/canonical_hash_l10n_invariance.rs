//! Teste consumidor de integração garantindo que `canonical_digest`, separadores
//! de domínio FIPS 204 e verificação `ML-DSA-65` em `arkhe-os-verify` permanecem
//! bit-a-bit idênticos independentemente do `Locale` (`PtBr` vs `EnUs`), enquanto
//! as mensagens de erro humanas variam conforme o idioma.

use std::sync::Mutex;

use arkhe_l10n::Locale;
use arkhe_mmr::{Mmr, PROFILE_ID};
use arkhe_os_core::types::GateResult;
use arkhe_os_verify::gates::{gate_hash, gate_sanitization};
use arkhe_os_verify::pqc::{
    akg_cbor_v1_blake3, verify_hybrid_pqc, verify_mldsa65_strict,
    Fips204Context as PqcFips204Context, HybridPqcEvidence,
};
use arkhe_os_verify::verify::format_human_report;
use arkhe_os_verify::{
    emit_ml_dsa_65_envelope, verify_artifact_report, verify_envelope_report,
    verify_signed_rule_shift, Fips204Context as EnvelopeFips204Context, SignedRuleShiftEnvelope,
    VerificationEvidence, VerifyExitCode, RULE_SHIFT_DOMAIN_SEPARATOR, RULE_SHIFT_FIPS204_CONTEXT,
};
use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, PqcError};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};

static LOCALE_ENV_LOCK: Mutex<()> = Mutex::new(());

struct LocaleEnvGuard {
    previous_arkhe_lang: Option<String>,
}

impl LocaleEnvGuard {
    fn set(locale: Locale) -> Self {
        let previous_arkhe_lang = std::env::var("ARKHE_LANG").ok();
        std::env::set_var("ARKHE_LANG", locale.as_str());
        Self {
            previous_arkhe_lang,
        }
    }
}

impl Drop for LocaleEnvGuard {
    fn drop(&mut self) {
        match &self.previous_arkhe_lang {
            Some(prev) => std::env::set_var("ARKHE_LANG", prev),
            None => std::env::remove_var("ARKHE_LANG"),
        }
    }
}

fn with_active_locale<T>(locale: Locale, f: impl FnOnce() -> T) -> T {
    let _lock = LOCALE_ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _guard = LocaleEnvGuard::set(locale);
    assert_eq!(
        Locale::active(),
        locale,
        "Locale::active() deve refletir ARKHE_LANG={}",
        locale.as_str()
    );
    f()
}

fn independent_rule_shift_digest(envelope: &SignedRuleShiftEnvelope) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"arkhe-os:realtime-rule-shift:v1");
    hasher.update(&(envelope.rule_id.len() as u64).to_be_bytes());
    hasher.update(envelope.rule_id.as_bytes());
    hasher.update(&(envelope.policy_payload.len() as u64).to_be_bytes());
    hasher.update(&envelope.policy_payload);
    hasher.update(&envelope.sequence.to_be_bytes());
    hasher.update(&envelope.nonce);
    hasher.update(&(envelope.fips204_context.len() as u64).to_be_bytes());
    hasher.update(&envelope.fips204_context);
    *hasher.finalize().as_bytes()
}

#[test]
fn test_ptbr_localization_preserves_canonical_digest_and_pqc_domain() {
    // 1. Separadores de domínio canônicos e catálogo FIPS 204 imutáveis sob PtBr e EnUs.
    let expected_contexts: [(PqcFips204Context, &[u8]); 7] = [
        (PqcFips204Context::WormgraphV1, b"arkhe-wormgraph-v1"),
        (PqcFips204Context::EvidentialV2, b"arkhe-evidential-v2"),
        (PqcFips204Context::AfirV2, b"arkhe-afir-v2"),
        (PqcFips204Context::Rfc0002V1, b"arkhe-rfc0002-v1"),
        (PqcFips204Context::C2paClaimV1, b"arkhe-c2pa-claim-v1"),
        (PqcFips204Context::RbbEvidenceV3, b"ARKHE_RBB_EVIDENCE_V3"),
        (PqcFips204Context::RbbAttestV1, b"ARKHE_RBB_ATTEST_V1"),
    ];

    assert_eq!(PqcFips204Context::ALL.len(), expected_contexts.len());

    let (domains_pt, domains_en) = (
        with_active_locale(Locale::PtBr, || {
            let ctxs: Vec<&[u8]> = PqcFips204Context::ALL
                .iter()
                .map(|c| c.as_bytes())
                .collect();
            (
                RULE_SHIFT_DOMAIN_SEPARATOR,
                RULE_SHIFT_FIPS204_CONTEXT,
                ctxs,
            )
        }),
        with_active_locale(Locale::EnUs, || {
            let ctxs: Vec<&[u8]> = PqcFips204Context::ALL
                .iter()
                .map(|c| c.as_bytes())
                .collect();
            (
                RULE_SHIFT_DOMAIN_SEPARATOR,
                RULE_SHIFT_FIPS204_CONTEXT,
                ctxs,
            )
        }),
    );

    assert_eq!(domains_pt, domains_en);
    assert_eq!(domains_pt.0, b"arkhe-os:realtime-rule-shift:v1");
    assert_eq!(domains_pt.1, b"arkhe-rfc0002-v1");
    for (ctx, expected_bytes) in expected_contexts {
        assert_eq!(ctx.as_bytes(), expected_bytes);
        assert!(PqcFips204Context::is_registered(expected_bytes));
    }

    // 2. Rejeição fail-closed se um domínio canônico for mutado ou localizado.
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x5Au8; 32]);
    let pk_bytes = pk.to_bytes();
    let msg = b"artefato-invariancia-l10n-v1";
    let fallback_valid_sig = sk
        .sign_deterministic(msg, PqcFips204Context::WormgraphV1.as_bytes())
        .expect("assinatura determinística FIPS 204");

    for mutated_or_localized_ctx in [
        b"".as_slice(),
        b"arkhe-grafo-verme-v1".as_slice(),
        b"arkhe-evidencial-v2".as_slice(),
        b"arkhe-os:mudanca-regra-tempo-real:v1".as_slice(),
    ] {
        assert!(
            !PqcFips204Context::is_registered(mutated_or_localized_ctx),
            "contexto mutado/localizado não pode ser aceito no catálogo normativo"
        );
        let sig = if mutated_or_localized_ctx.is_empty() {
            assert_eq!(
                sk.sign_deterministic(msg, mutated_or_localized_ctx),
                Err(PqcError::EmptyContext)
            );
            fallback_valid_sig
        } else {
            sk.sign_deterministic(msg, mutated_or_localized_ctx)
                .expect("assinatura determinística FIPS 204")
        };
        for locale in [Locale::PtBr, Locale::EnUs] {
            let res = with_active_locale(locale, || {
                verify_mldsa65_strict(&pk_bytes, msg, &sig, mutated_or_localized_ctx)
            });
            assert!(
                res.is_err(),
                "verify_mldsa65_strict deve rejeitar contexto mutado/localizado sob {locale}"
            );
        }
    }

    // 3. `SignedRuleShiftEnvelope::canonical_digest` e `verify_signed_rule_shift`
    //    permanecem bit-a-bit idênticos sob PtBr e EnUs e vinculados ao domínio canônico.
    let mut rule_envelope = SignedRuleShiftEnvelope {
        rule_id: "policy.l10n.invariance.v1".to_string(),
        policy_payload: br#"{"max_rps":250,"mode":"fail-closed"}"#.to_vec(),
        sequence: 7,
        nonce: [0x3Cu8; 32],
        fips204_context: RULE_SHIFT_FIPS204_CONTEXT.to_vec(),
        signature: Vec::new(),
    };
    let expected_rule_digest = independent_rule_shift_digest(&rule_envelope);
    let rule_sig = sk
        .sign_deterministic(&expected_rule_digest, RULE_SHIFT_FIPS204_CONTEXT)
        .expect("assinatura determinística ML-DSA-65 para regra");
    rule_envelope.signature = rule_sig.to_vec();

    let (digest_pt, verified_pt) = with_active_locale(Locale::PtBr, || {
        let digest = rule_envelope.canonical_digest();
        let verified = verify_signed_rule_shift(&rule_envelope, &pk_bytes, 6)
            .expect("envelope válido deve passar sob Locale::PtBr");
        (digest, verified)
    });
    let (digest_en, verified_en) = with_active_locale(Locale::EnUs, || {
        let digest = rule_envelope.canonical_digest();
        let verified = verify_signed_rule_shift(&rule_envelope, &pk_bytes, 6)
            .expect("envelope válido deve passar sob Locale::EnUs");
        (digest, verified)
    });

    assert_eq!(digest_pt, digest_en);
    assert_eq!(digest_pt, expected_rule_digest);
    assert_eq!(verified_pt, verified_en);
    assert_eq!(verified_pt.digest, expected_rule_digest);

    // Mutar/localizar o contexto do envelope altera o digest e invalida a verificação.
    let mut localized_envelope = rule_envelope.clone();
    localized_envelope.fips204_context = b"arkhe-rfc0002-pt-br-v1".to_vec();
    assert_ne!(localized_envelope.canonical_digest(), expected_rule_digest);
    assert!(verify_signed_rule_shift(&localized_envelope, &pk_bytes, 6).is_err());

    // 4. `pqc.rs`: `verify_mldsa65_strict`, `akg_cbor_v1_blake3` e `verify_hybrid_pqc`
    //    produzem vereditos e digests idênticos sob PtBr e EnUs.
    for ctx in PqcFips204Context::ALL {
        let ctx_bytes = ctx.as_bytes();
        let sig = sk
            .sign_deterministic(msg, ctx_bytes)
            .expect("assinatura determinística FIPS 204");
        let ok_pt = with_active_locale(Locale::PtBr, || {
            verify_mldsa65_strict(&pk_bytes, msg, &sig, ctx_bytes)
        });
        let ok_en = with_active_locale(Locale::EnUs, || {
            verify_mldsa65_strict(&pk_bytes, msg, &sig, ctx_bytes)
        });
        assert_eq!(ok_pt, Ok(()));
        assert_eq!(ok_en, Ok(()));
    }

    let cbor_payload = serde_json::json!({
        "domain": "arkhe-wormgraph-v1",
        "seq": 42,
        "flags": [true, false]
    });
    let cbor_digest_pt =
        with_active_locale(Locale::PtBr, || akg_cbor_v1_blake3(&cbor_payload).unwrap());
    let cbor_digest_en =
        with_active_locale(Locale::EnUs, || akg_cbor_v1_blake3(&cbor_payload).unwrap());
    assert_eq!(cbor_digest_pt, cbor_digest_en);

    let hybrid_artifact = b"artefato-hibrido-invariante-l10n";
    let expected_blake3 = *blake3::hash(hybrid_artifact).as_bytes();
    let ed_sk = EdSigningKey::from_bytes(&[0x77u8; 32]);
    let ed_pk = ed_sk.verifying_key().to_bytes();
    let ed_sig = ed_sk.sign(hybrid_artifact).to_bytes();
    let hybrid_ctx = PqcFips204Context::WormgraphV1.as_bytes();
    let hybrid_mldsa_sig = sk
        .sign_deterministic(hybrid_artifact, hybrid_ctx)
        .expect("assinatura híbrida ML-DSA-65");
    let mmr = Mmr::from_raw_leaves(&[&expected_blake3[..]]);
    let mmr_root = mmr.root();
    let mmr_proof = arkhe_mmr::InclusionProof {
        profile: PROFILE_ID.to_string(),
        leaf_index: 0,
        total_leaves: 1,
        hashes: vec![],
        directions: vec![],
    };

    let build_hybrid = |ctx: &'static [u8]| HybridPqcEvidence {
        artifact: hybrid_artifact,
        expected_blake3: &expected_blake3,
        ed25519_pk: &ed_pk,
        ed25519_sig: &ed_sig,
        mldsa65_pk: &pk_bytes,
        mldsa65_sig: &hybrid_mldsa_sig,
        fips204_context: ctx,
        mmr_leaf: &expected_blake3,
        mmr_proof: &mmr_proof,
        mmr_root: &mmr_root,
    };

    let hybrid_pt =
        with_active_locale(Locale::PtBr, || verify_hybrid_pqc(build_hybrid(hybrid_ctx)));
    let hybrid_en =
        with_active_locale(Locale::EnUs, || verify_hybrid_pqc(build_hybrid(hybrid_ctx)));
    assert_eq!(hybrid_pt, GateResult::Pass);
    assert_eq!(hybrid_en, GateResult::Pass);

    let hybrid_mutated = verify_hybrid_pqc(build_hybrid(b"arkhe-wormgraph-ptbr-v1"));
    assert!(matches!(hybrid_mutated, GateResult::Fail(_)));

    // 5. `ReceiptEnvelope::canonical_digest` e `verify_envelope_report` preservam o digest
    //    enquanto o relatório humano varia conforme o idioma.
    let (env_pt, env_pk_pt) = with_active_locale(Locale::PtBr, || {
        emit_ml_dsa_65_envelope(
            msg,
            EnvelopeFips204Context::WormgraphV1,
            None,
            &[0x6Bu8; 32],
        )
        .expect("emissão ML-DSA-65 sob PtBr")
    });
    let (env_en, env_pk_en) = with_active_locale(Locale::EnUs, || {
        emit_ml_dsa_65_envelope(
            msg,
            EnvelopeFips204Context::WormgraphV1,
            None,
            &[0x6Bu8; 32],
        )
        .expect("emissão ML-DSA-65 sob EnUs")
    });
    assert_eq!(env_pk_pt, env_pk_en);
    assert_eq!(env_pt.canonical_digest(), env_en.canonical_digest());

    let encoded_envelope = env_pt.encode_cbor();
    let report_pt = with_active_locale(Locale::PtBr, || {
        verify_envelope_report("recibo.cbor", &encoded_envelope, &env_pk_pt, Some(msg))
    });
    let report_en = with_active_locale(Locale::EnUs, || {
        verify_envelope_report("recibo.cbor", &encoded_envelope, &env_pk_en, Some(msg))
    });
    assert_eq!(report_pt.exit_code, VerifyExitCode::Verified.as_u8());
    assert_eq!(report_en.exit_code, VerifyExitCode::Verified.as_u8());
    assert_eq!(report_pt.record_hash, report_en.record_hash);

    let human_pt = format_human_report(&report_pt, Locale::PtBr);
    let human_en = format_human_report(&report_en, Locale::EnUs);
    assert_ne!(human_pt, human_en);
    assert!(human_pt.contains("Resultado: VERIFIED"));
    assert!(human_pt.contains("Código de Saída: 0"));
    assert!(human_en.contains("Result: VERIFIED"));
    assert!(human_en.contains("Exit Code: 0"));
    assert!(human_pt.contains(&report_pt.record_hash));
    assert!(human_en.contains(&report_en.record_hash));

    // 6. Mensagens de erro humanas variam entre PtBr e EnUs mantendo códigos estruturados
    //    e `record_hash` idênticos.
    let wrong_hash = [0xFFu8; 32];
    let bad_evidence = VerificationEvidence {
        artifact: hybrid_artifact,
        expected_blake3: &wrong_hash,
        verifying_key: &ed_pk,
        signature: &ed_sig,
        leaf_index: 0,
        siblings: &[],
        root: &mmr_root,
    };

    let mismatch_report_pt = with_active_locale(Locale::PtBr, || {
        verify_artifact_report("artefato.bin", hybrid_artifact, Some(&bad_evidence))
    });
    let mismatch_report_en = with_active_locale(Locale::EnUs, || {
        verify_artifact_report("artefato.bin", hybrid_artifact, Some(&bad_evidence))
    });

    assert_eq!(
        mismatch_report_pt.record_hash,
        mismatch_report_en.record_hash
    );
    assert_eq!(
        mismatch_report_pt.exit_code,
        VerifyExitCode::HashMismatch.as_u8()
    );
    assert_eq!(mismatch_report_pt.exit_code, mismatch_report_en.exit_code);
    assert_eq!(mismatch_report_pt.gates[1].code, "GATE_HASH_MISMATCH");
    assert_eq!(mismatch_report_en.gates[1].code, "GATE_HASH_MISMATCH");
    assert_ne!(
        mismatch_report_pt.gates[1].message,
        mismatch_report_en.gates[1].message
    );
    assert!(mismatch_report_pt.gates[1].message.contains("não confere"));
    assert!(mismatch_report_en.gates[1]
        .message
        .contains("does not match"));

    let empty_gate = gate_sanitization(b"");
    assert_eq!(empty_gate.code(), "GATE_EMPTY_INPUT");
    assert_eq!(empty_gate.localized_message(Locale::PtBr), "Entrada vazia.");
    assert_eq!(empty_gate.localized_message(Locale::EnUs), "Empty input.");

    let hash_gate = gate_hash(hybrid_artifact, &wrong_hash);
    assert_eq!(hash_gate.code(), "GATE_HASH_MISMATCH");
    assert_ne!(
        hash_gate.localized_message(Locale::PtBr),
        hash_gate.localized_message(Locale::EnUs)
    );
}
