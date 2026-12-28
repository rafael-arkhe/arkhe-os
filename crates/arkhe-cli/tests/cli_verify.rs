use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use arkhe_os_verify::{
    emit_ml_dsa_65_envelope, AssuranceGateStatus, ExternalEvaluatorIdentity, ExternalEvaluatorRole,
    Fips204Context, MmrProofRef, ReceiptEnvelope, ReplicationManifestV1, ReplicationMode, SuiteId,
    INDEPENDENT_ASSURANCE_VERSION_V1, RECEIPT_ENVELOPE_VERSION_V1,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use tempfile::tempdir;

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

fn single_leaf_root(artifact: &[u8]) -> [u8; 32] {
    let digest = blake3::hash(artifact);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(digest.as_bytes());
    *hasher.finalize().as_bytes()
}

fn signed_manifest_for(
    expected_artifact_digest: [u8; 32],
    dep_root: [u8; 32],
) -> ReplicationManifestV1 {
    let signing = SigningKey::from_bytes(&[0x42u8; 32]);
    let mut metrics = BTreeMap::new();
    metrics.insert("avc_composite_index".to_string(), 0.91);

    let mut manifest = ReplicationManifestV1 {
        assurance_version: INDEPENDENT_ASSURANCE_VERSION_V1.to_string(),
        criteria_satisfied: true,
        environment_digest: hex::encode([0x44u8; 32]),
        evaluator: ExternalEvaluatorIdentity {
            credential_id: "cred-arkhe-cli-01".to_string(),
            evaluator_id: "ext-arkhe-cli-01".to_string(),
            organization: "Independent Audit Lab".to_string(),
            process_id: "pid-arkhe-cli-01".to_string(),
            pubkey_hex: hex::encode(signing.verifying_key().to_bytes()),
            role: ExternalEvaluatorRole::BlindReplicator,
        },
        expires_at: 1_700_086_400,
        replicated_artifact_digest: hex::encode(expected_artifact_digest),
        replicated_at: 1_700_000_000,
        replicated_bundle_digest: hex::encode([0x11u8; 32]),
        replicated_dependency_root_digest: hex::encode(dep_root),
        replicated_metrics: metrics,
        replicated_verdict: AssuranceGateStatus::VerifiedInProtocolScope,
        replication_id: "rep-arkhe-cli-001".to_string(),
        replication_mode: ReplicationMode::Blind,
        signature_hex: "0".repeat(128),
        leaf_index: 0,
        siblings: Vec::new(),
    };
    let message = manifest
        .canonical_signing_message()
        .expect("serializar payload canônico de assinatura");
    manifest.signature_hex = hex::encode(signing.sign(&message).to_bytes());
    manifest
}

fn valid_evidence_for(artifact: &[u8]) -> ReplicationManifestV1 {
    let expected = *blake3::hash(artifact).as_bytes();
    let root = single_leaf_root(artifact);
    signed_manifest_for(expected, root)
}

fn write_json(path: &Path, evidence: &ReplicationManifestV1) {
    let body = serde_json::to_vec_pretty(evidence).expect("serializar manifesto JSON");
    fs::write(path, body).expect("gravar arquivo de manifesto");
}

#[test]
fn arkhe_cli_verify_json_and_semantic_exit_codes() {
    let dir = tempdir().expect("criar diretório temporário");

    // 1. Artefato + evidência válidos -> exit 0 + contrato JSON completo
    let artifact_bytes = b"arkhe-cli-valid-artifact-payload";
    let artifact_path = dir.path().join("model.safetensors");
    fs::write(&artifact_path, artifact_bytes).expect("gravar artefato válido");

    let valid_ev = valid_evidence_for(artifact_bytes);
    let valid_ev_path = dir.path().join("valid-evidence.json");
    write_json(&valid_ev_path, &valid_ev);

    let out = Command::new(arkhe_bin())
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            valid_ev_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify válido");

    assert_eq!(
        out.status.code(),
        Some(0),
        "esperado exit 0 para artefato válido; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("stdout deve ser JSON válido");
    assert_eq!(json["status"], "VERIFIED");
    assert_eq!(json["artifact"], artifact_path.display().to_string());
    assert_eq!(
        json["record_hash"],
        blake3::hash(artifact_bytes).to_hex().as_str()
    );
    assert_eq!(json["exit_code"], 0);
    let gates = json["gates"]
        .as_array()
        .expect("campo gates deve ser array");
    assert_eq!(gates.len(), 4);
    for (idx, gate) in gates.iter().enumerate() {
        assert_eq!(gate["gate_id"], idx);
        assert_eq!(gate["status"], "VERIFIED");
        assert_eq!(gate["code"], "GATE_PASS");
    }

    // Saída humana localizada também retorna exit 0
    let human_out = Command::new(arkhe_bin())
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            valid_ev_path.to_str().unwrap(),
        ])
        .output()
        .expect("executar arkhe verify saída humana");
    assert_eq!(human_out.status.code(), Some(0));
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_stdout.contains("Resultado: VERIFIED"));
    assert!(human_stdout.contains("Código de Saída: 0"));

    // 2. Envelope ML-DSA-65 válido -> exit 0
    let (env, pk) = emit_ml_dsa_65_envelope(
        artifact_bytes,
        Fips204Context::ReceiptEnvelopeV1,
        Some(MmrProofRef {
            root: single_leaf_root(artifact_bytes),
            leaf_index: 0,
            total_leaves: 1,
        }),
        &[0x65u8; 32],
    )
    .expect("emitir envelope ML-DSA-65");
    let env_path = dir.path().join("receipt.cbor");
    let pk_path = dir.path().join("mldsa65.pk");
    fs::write(&env_path, env.encode_cbor()).expect("gravar envelope");
    fs::write(&pk_path, pk).expect("gravar chave pública");

    let env_out = Command::new(arkhe_bin())
        .args([
            "verify",
            "--envelope",
            env_path.to_str().unwrap(),
            "--key",
            pk_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify --envelope");
    assert_eq!(
        env_out.status.code(),
        Some(0),
        "esperado exit 0 para envelope ML-DSA-65 válido; stdout={}, stderr={}",
        String::from_utf8_lossy(&env_out.stdout),
        String::from_utf8_lossy(&env_out.stderr)
    );
    let env_json: Value = serde_json::from_slice(&env_out.stdout).expect("JSON válido");
    assert_eq!(env_json["status"], "VERIFIED");
    assert_eq!(env_json["exit_code"], 0);

    // 3. Entradas malformadas -> exit 1 (artefato vazio, evidência JSON quebrada, CBOR inválido)
    let empty_path = dir.path().join("empty.bin");
    fs::write(&empty_path, b"").expect("gravar artefato vazio");
    let empty_out = Command::new(arkhe_bin())
        .args(["verify", empty_path.to_str().unwrap(), "--json"])
        .output()
        .expect("executar arkhe verify vazio");
    assert_eq!(empty_out.status.code(), Some(1));
    let empty_json: Value = serde_json::from_slice(&empty_out.stdout).expect("JSON válido");
    assert_eq!(empty_json["status"], "FAILED");
    assert_eq!(empty_json["exit_code"], 1);
    assert_eq!(empty_json["gates"][0]["code"], "GATE_EMPTY_INPUT");

    let bad_ev_path = dir.path().join("bad-evidence.json");
    fs::write(&bad_ev_path, b"{not-valid-json").expect("gravar JSON malformado");
    let bad_ev_out = Command::new(arkhe_bin())
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            bad_ev_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify evidência malformada");
    assert_eq!(bad_ev_out.status.code(), Some(1));

    let bad_cbor_path = dir.path().join("bad.cbor");
    fs::write(&bad_cbor_path, b"\xff\xff\x00").expect("gravar CBOR inválido");
    let bad_cbor_out = Command::new(arkhe_bin())
        .args([
            "verify",
            "--envelope",
            bad_cbor_path.to_str().unwrap(),
            "--key",
            pk_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify CBOR inválido");
    assert_eq!(bad_cbor_out.status.code(), Some(1));

    // 4. Divergência de hash BLAKE3 -> exit 2
    let bad_hash_ev = signed_manifest_for([0xAAu8; 32], single_leaf_root(artifact_bytes));
    let bad_hash_path = dir.path().join("bad-hash.json");
    write_json(&bad_hash_path, &bad_hash_ev);
    let hash_out = Command::new(arkhe_bin())
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            bad_hash_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify hash divergente");
    assert_eq!(hash_out.status.code(), Some(2));
    let hash_json: Value = serde_json::from_slice(&hash_out.stdout).expect("JSON válido");
    assert_eq!(hash_json["status"], "FAILED");
    assert_eq!(hash_json["exit_code"], 2);
    assert_eq!(hash_json["gates"][1]["code"], "GATE_HASH_MISMATCH");

    // 5. Sem evidência (fail-closed) -> GATE_EVIDENCE_REQUIRED e exit 3
    let no_ev_out = Command::new(arkhe_bin())
        .args(["verify", artifact_path.to_str().unwrap(), "--json"])
        .output()
        .expect("executar arkhe verify sem evidência");
    assert_eq!(no_ev_out.status.code(), Some(3));
    let no_ev_json: Value = serde_json::from_slice(&no_ev_out.stdout).expect("JSON válido");
    assert_eq!(no_ev_json["status"], "FAILED");
    assert_eq!(no_ev_json["exit_code"], 3);
    assert_eq!(no_ev_json["gates"][2]["code"], "GATE_EVIDENCE_REQUIRED");

    // 6. Assinatura Ed25519 rejeitada -> exit 3
    let mut bad_sig_ev = valid_ev.clone();
    bad_sig_ev.signature_hex = hex::encode([0x11u8; 64]);
    let bad_sig_path = dir.path().join("bad-sig.json");
    write_json(&bad_sig_path, &bad_sig_ev);
    let sig_out = Command::new(arkhe_bin())
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            bad_sig_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify assinatura inválida");
    assert_eq!(sig_out.status.code(), Some(3));
    let sig_json: Value = serde_json::from_slice(&sig_out.stdout).expect("JSON válido");
    assert_eq!(sig_json["exit_code"], 3);
    assert_eq!(sig_json["gates"][2]["code"], "GATE_SIGNATURE_REJECTED");

    // 7. Downgrade de suite ML-DSA-65 para Ed25519 -> exit 3 sob SuitePolicy::mldsa65_only()
    let downgrade_env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest: env.payload_digest,
        mmr_proof: env.mmr_proof,
        signature: vec![0u8; 64],
    };
    let downgrade_path = dir.path().join("downgrade.cbor");
    fs::write(&downgrade_path, downgrade_env.encode_cbor()).expect("gravar envelope downgrade");
    let downgrade_out = Command::new(arkhe_bin())
        .args([
            "verify",
            "--envelope",
            downgrade_path.to_str().unwrap(),
            "--key",
            pk_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify downgrade");
    assert_eq!(downgrade_out.status.code(), Some(3));
    let downgrade_json: Value = serde_json::from_slice(&downgrade_out.stdout).expect("JSON válido");
    assert_eq!(downgrade_json["status"], "FAILED");
    assert_eq!(downgrade_json["exit_code"], 3);
    assert_eq!(
        downgrade_json["gates"][2]["code"],
        "GATE_SIGNATURE_REJECTED"
    );

    // 8. Falha de inclusão Merkle -> exit 4
    let bad_root_ev = signed_manifest_for(*blake3::hash(artifact_bytes).as_bytes(), [0xFFu8; 32]);
    let bad_root_path = dir.path().join("bad-root.json");
    write_json(&bad_root_path, &bad_root_ev);
    let merkle_out = Command::new(arkhe_bin())
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            bad_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify inclusão inválida");
    assert_eq!(merkle_out.status.code(), Some(4));
    let merkle_json: Value = serde_json::from_slice(&merkle_out.stdout).expect("JSON válido");
    assert_eq!(merkle_json["status"], "FAILED");
    assert_eq!(merkle_json["exit_code"], 4);
    assert_eq!(
        merkle_json["gates"][3]["code"],
        "GATE_INCLUSION_PROOF_INVALID"
    );
}

#[test]
fn arkhe_cli_subcommands_dispatch_health_and_tui_flags() {
    // arkhe daemon --health
    let health = Command::new(arkhe_bin())
        .args(["daemon", "--health"])
        .output()
        .expect("executar arkhe daemon --health");
    assert!(
        health.status.success(),
        "arkhe daemon --health falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&health.stdout),
        String::from_utf8_lossy(&health.stderr)
    );
    assert!(String::from_utf8_lossy(&health.stdout).contains("saúde OK"));

    // arkhe daemon --boot-check
    let boot = Command::new(arkhe_bin())
        .args(["daemon", "--boot-check"])
        .output()
        .expect("executar arkhe daemon --boot-check");
    assert!(
        boot.status.success(),
        "arkhe daemon --boot-check falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&boot.stdout),
        String::from_utf8_lossy(&boot.stderr)
    );
    assert!(String::from_utf8_lossy(&boot.stdout).contains("inicialização concluída"));

    // arkhe tui --help valida exposição de flags do launcher TUI
    let tui_help = Command::new(arkhe_bin())
        .args(["tui", "--help"])
        .output()
        .expect("executar arkhe tui --help");
    assert!(tui_help.status.success());
    let help_stdout = String::from_utf8_lossy(&tui_help.stdout);
    assert!(help_stdout.contains("--endpoint"));
    assert!(help_stdout.contains("--runtime-url"));
    assert!(help_stdout.contains("--demo"));

    // arkhe tui com endpoint inacessível falha em modo fail-closed desconectado
    let tui_disconnected = Command::new(arkhe_bin())
        .args(["tui", "--endpoint", "http://127.0.0.1:1"])
        .output()
        .expect("executar arkhe tui desconectado");
    assert!(
        !tui_disconnected.status.success(),
        "arkhe tui com endpoint inacessível deve encerrar com falha fail-closed"
    );
    let stderr = String::from_utf8_lossy(&tui_disconnected.stderr);
    assert!(
        stderr.contains("DESCONECTADO") || stderr.contains("DISCONNECTED"),
        "esperado banner fail-closed em stderr; recebido: {stderr}"
    );
}

#[test]
fn arkhe_cli_completions_generates_scripts_for_bash_zsh_fish_powershell() {
    let cases = [
        ("bash", "_arkhe"),
        ("zsh", "#compdef arkhe"),
        ("fish", "complete -c arkhe"),
        ("powershell", "Register-ArgumentCompleter"),
        ("elvish", "set edit:completion:arg-completer[arkhe]"),
    ];

    for (shell, expected_marker) in cases {
        let out = Command::new(arkhe_bin())
            .args(["completions", shell])
            .output()
            .unwrap_or_else(|err| panic!("falha ao executar arkhe completions {shell}: {err}"));

        assert!(
            out.status.success(),
            "arkhe completions {shell} falhou: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let script = String::from_utf8(out.stdout)
            .unwrap_or_else(|err| panic!("saída UTF-8 inválida para {shell}: {err}"));
        assert!(
            !script.trim().is_empty(),
            "script de autocompletar vazio para {shell}"
        );
        assert!(
            script.contains(expected_marker),
            "script para {shell} não contém marcador esperado '{expected_marker}'"
        );
        for subcommand in ["verify", "daemon", "tui", "completions"] {
            assert!(
                script.contains(subcommand),
                "script para {shell} não referencia o subcomando '{subcommand}'"
            );
        }
    }

    // Shell não suportado deve encerrar com erro
    let invalid = Command::new(arkhe_bin())
        .args(["completions", "shell-inexistente"])
        .output()
        .expect("executar arkhe completions com shell inválido");
    assert!(
        !invalid.status.success(),
        "arkhe completions com shell inválido deveria falhar"
    );
}

#[test]
fn arkhe_cli_verify_rejects_pickle_and_invalid_portable_artifacts_fail_closed() {
    let dir = tempdir().expect("criar diretório temporário");

    // 1. Extensão .pkl explícita deve falhar fechado no Gate 0 (exit 1)
    let pkl_path = dir.path().join("modelo.pkl");
    fs::write(&pkl_path, b"payload-comum").expect("gravar .pkl");
    let out_pkl = Command::new(arkhe_bin())
        .args(["verify", pkl_path.to_str().unwrap(), "--json"])
        .output()
        .expect("executar arkhe verify em .pkl");
    assert_eq!(out_pkl.status.code(), Some(1));
    let json_pkl: Value = serde_json::from_slice(&out_pkl.stdout).expect("JSON válido");
    assert_eq!(json_pkl["status"], "FAILED");
    assert_eq!(json_pkl["gates"][0]["code"], "GATE_FORBIDDEN_PICKLE");

    // 2. Pickle protocolo 4 disfarçado como .safetensors deve falhar fechado (exit 1)
    let disguised_path = dir.path().join("disfarce.safetensors");
    fs::write(
        &disguised_path,
        b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.",
    )
    .expect("gravar pickle disfarçado");
    let out_disguised = Command::new(arkhe_bin())
        .args(["verify", disguised_path.to_str().unwrap(), "--json"])
        .output()
        .expect("executar arkhe verify em pickle disfarçado");
    assert_eq!(out_disguised.status.code(), Some(1));
    let json_disguised: Value = serde_json::from_slice(&out_disguised.stdout).expect("JSON válido");
    assert_eq!(json_disguised["gates"][0]["code"], "GATE_FORBIDDEN_PICKLE");

    // 3. .rvqs com cabeçalho truncado/adulterado deve falhar fechado (exit 1)
    let bad_rvqs_path = dir.path().join("quebrado.rvqs");
    fs::write(&bad_rvqs_path, b"RVQS\x01\x00\x00\x00truncado").expect("gravar .rvqs inválido");
    let out_rvqs = Command::new(arkhe_bin())
        .args(["verify", bad_rvqs_path.to_str().unwrap(), "--json"])
        .output()
        .expect("executar arkhe verify em .rvqs inválido");
    assert_eq!(out_rvqs.status.code(), Some(1));
    let json_rvqs: Value = serde_json::from_slice(&out_rvqs.stdout).expect("JSON válido");
    assert_eq!(
        json_rvqs["gates"][0]["code"],
        "GATE_INVALID_PORTABLE_FORMAT"
    );

    // 4. Template .jinja com payload SSTI deve falhar fechado (exit 1)
    let ssti_path = dir.path().join("ataque.jinja");
    fs::write(
        &ssti_path,
        b"{{ ''.__class__.__mro__[1].__subclasses__() }}",
    )
    .expect("gravar .jinja SSTI");
    let out_ssti = Command::new(arkhe_bin())
        .args(["verify", ssti_path.to_str().unwrap(), "--json"])
        .output()
        .expect("executar arkhe verify em .jinja SSTI");
    assert_eq!(out_ssti.status.code(), Some(1));
    let json_ssti: Value = serde_json::from_slice(&out_ssti.stdout).expect("JSON válido");
    assert_eq!(json_ssti["gates"][0]["code"], "GATE_FORBIDDEN_SSTI");
}

#[test]
fn cli_usf_p7_commands_enforce_canonical_catalog_and_fail_closed_gates() {
    // 1. arkhe usf status --json -> telemetria viva 25/25, 16/16 AC PASS, Freeze Gate NOT_AUTHORIZED, USF-FND-003
    let status_out = Command::new(arkhe_bin())
        .args(["usf", "status", "--json"])
        .output()
        .expect("executar arkhe usf status");
    assert_eq!(status_out.status.code(), Some(0));
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("JSON válido");
    assert_eq!(status_json["total_labs"], 25);
    assert_eq!(status_json["implemented_labs"], 25);
    assert_eq!(status_json["passed_labs"], 25);
    assert_eq!(status_json["ac_gates_total"], 16);
    assert_eq!(status_json["ac_gates_passed"], 16);
    assert_eq!(status_json["telemetry_status"], "VERIFIED");
    assert!(status_json["telemetry_jcs_sha256"]
        .as_str()
        .unwrap_or_default()
        .starts_with("sha256:"));
    assert_eq!(status_json["freeze_gate"], "NOT_AUTHORIZED");
    assert_eq!(
        status_json["freeze_gate_label"],
        "Freeze Gate: NOT_AUTHORIZED"
    );
    assert_eq!(status_json["policy_authority"], "USF-FND-003");
    assert!(status_json["authority_notice"]
        .as_str()
        .unwrap_or_default()
        .contains("Sem autoridade de segurança"));

    // 2. arkhe usf catalog --family A --json -> 5 labs da Família A (todos 5/5 implementados e PASS)
    let cat_out = Command::new(arkhe_bin())
        .args(["usf", "catalog", "--family", "A", "--json"])
        .output()
        .expect("executar arkhe usf catalog");
    assert_eq!(cat_out.status.code(), Some(0));
    let cat_json: Value = serde_json::from_slice(&cat_out.stdout).expect("JSON válido");
    assert_eq!(cat_json["total_labs"], 5);
    assert_eq!(cat_json["implemented_labs"], 5);
    assert_eq!(cat_json["passed_labs"], 5);

    // 3. arkhe usf check-fhs: leitura em /etc permitida (exit 0), escrita em /boot bloqueada (exit 2)
    let fhs_ok = Command::new(arkhe_bin())
        .args([
            "usf",
            "check-fhs",
            "--path",
            "/etc/hostname",
            "--op",
            "read",
            "--zone",
            "z1",
            "--json",
        ])
        .output()
        .expect("executar arkhe usf check-fhs permitido");
    assert_eq!(fhs_ok.status.code(), Some(0));
    let fhs_ok_json: Value = serde_json::from_slice(&fhs_ok.stdout).expect("JSON válido");
    assert_eq!(fhs_ok_json["allowed"], true);
    assert_eq!(fhs_ok_json["verdict"], "PASS");

    let fhs_deny = Command::new(arkhe_bin())
        .args([
            "usf",
            "check-fhs",
            "--path",
            "/boot/vmlinuz",
            "--op",
            "write",
            "--zone",
            "z1",
            "--json",
        ])
        .output()
        .expect("executar arkhe usf check-fhs bloqueado");
    assert_eq!(fhs_deny.status.code(), Some(2));
    let fhs_deny_json: Value = serde_json::from_slice(&fhs_deny.stdout).expect("JSON válido");
    assert_eq!(fhs_deny_json["allowed"], false);
    assert_eq!(fhs_deny_json["verdict"], "BLOCKED");

    // 4. arkhe usf check-evidence: PASS -> exit 0, INCONCLUSIVE -> exit 2 (fail-closed)
    let ev_pass = Command::new(arkhe_bin())
        .args([
            "usf",
            "check-evidence",
            "--id",
            "ev-cli-01",
            "--verdict",
            "pass",
            "--json",
        ])
        .output()
        .expect("executar arkhe usf check-evidence pass");
    assert_eq!(ev_pass.status.code(), Some(0));

    let ev_inc = Command::new(arkhe_bin())
        .args([
            "usf",
            "check-evidence",
            "--id",
            "ev-cli-02",
            "--verdict",
            "inconclusive",
            "--json",
        ])
        .output()
        .expect("executar arkhe usf check-evidence inconclusive");
    assert_eq!(ev_inc.status.code(), Some(2));
    let ev_inc_json: Value = serde_json::from_slice(&ev_inc.stdout).expect("JSON válido");
    assert_eq!(ev_inc_json["accepted"], false);
    assert_eq!(ev_inc_json["verdict"], "INCONCLUSIVE");
}
