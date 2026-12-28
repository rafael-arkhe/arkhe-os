use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[test]
fn arkhe_verify_health_flag_succeeds() {
    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .arg("--health")
        .output()
        .expect("falha ao executar arkhe-verify --health");

    assert!(
        output.status.success(),
        "arkhe-verify --health falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn arkhe_verify_boot_check_flag_succeeds() {
    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .arg("--boot-check")
        .output()
        .expect("falha ao executar arkhe-verify --boot-check");

    assert!(
        output.status.success(),
        "arkhe-verify --boot-check falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn arkhe_verify_daemon_exits_cleanly_on_sigterm() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar daemon arkhe-verify");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;

    for _ in 0..10 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("daemon ativo") {
            ready = true;
            break;
        }
    }
    assert!(ready, "daemon arkhe-verify não sinalizou prontidão");

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM ao daemon");

    let status = child
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-verify");
    assert!(
        status.success(),
        "arkhe-verify não encerrou com código 0 após SIGTERM: {status:?}"
    );
}

fn collect_workspace_binaries(workspace_root: &Path) -> HashSet<String> {
    let mut binaries = HashSet::new();
    let crates_dir = workspace_root.join("crates");
    for entry in fs::read_dir(&crates_dir).expect("falha ao listar crates/") {
        let entry = entry.expect("entrada inválida em crates/");
        let crate_path = entry.path();
        let manifest_path = crate_path.join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let manifest = fs::read_to_string(&manifest_path).expect("falha ao ler Cargo.toml");

        let mut in_bin_section = false;
        let mut package_name: Option<String> = None;
        let mut in_package_section = false;

        for raw_line in manifest.lines() {
            let line = raw_line.trim();
            if line.starts_with("[[bin]]") {
                in_bin_section = true;
                in_package_section = false;
                continue;
            }
            if line == "[package]" {
                in_package_section = true;
                in_bin_section = false;
                continue;
            }
            if line.starts_with('[') {
                in_bin_section = false;
                in_package_section = false;
                continue;
            }
            if let Some(rest) = line.strip_prefix("name") {
                if let Some(val) = rest.trim().strip_prefix('=') {
                    let name = val.trim().trim_matches('"').to_string();
                    if in_bin_section {
                        binaries.insert(name);
                    } else if in_package_section {
                        package_name = Some(name);
                    }
                }
            }
        }

        if crate_path.join("src/main.rs").is_file() {
            if let Some(name) = package_name {
                binaries.insert(name);
            }
        }

        let bin_dir = crate_path.join("src/bin");
        if bin_dir.is_dir() {
            for bin_entry in fs::read_dir(&bin_dir).expect("falha ao listar src/bin") {
                let bin_path = bin_entry.expect("entrada inválida em src/bin").path();
                if bin_path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    if let Some(stem) = bin_path.file_stem().and_then(|s| s.to_str()) {
                        binaries.insert(stem.to_string());
                    }
                }
            }
        }
    }
    binaries
}

#[test]
fn systemd_units_reference_existing_workspace_binaries_and_valid_config() {
    let workspace_root: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("raiz do workspace")
        .to_path_buf();

    let workspace_bins = collect_workspace_binaries(&workspace_root);
    let systemd_dir = workspace_root.join("packaging/arkhe-os/etc/systemd/system");

    let mut checked_units = 0usize;
    for entry in fs::read_dir(&systemd_dir).expect("falha ao listar unidades systemd") {
        let path = entry.expect("entrada inválida").path();
        if path.extension().and_then(|e| e.to_str()) != Some("service") {
            continue;
        }
        checked_units += 1;
        let content = fs::read_to_string(&path).expect("falha ao ler unidade systemd");
        for line in content.lines() {
            if let Some(cmd) = line.trim().strip_prefix("ExecStart=") {
                let exec_path = cmd.split_whitespace().next().unwrap_or("");
                if let Some(bin_name) = exec_path.strip_prefix("/usr/bin/") {
                    assert!(
                        workspace_bins.contains(bin_name),
                        "unidade {} referencia binário ausente '{}'; disponíveis: {:?}",
                        path.display(),
                        bin_name,
                        workspace_bins
                    );
                }
            }
        }
    }
    assert!(
        checked_units >= 5,
        "esperado ao menos 5 unidades .service, encontrado {checked_units}"
    );

    let health_unit =
        fs::read_to_string(systemd_dir.join("arkhe-health.service")).expect("arkhe-health.service");
    assert!(
        health_unit.contains("Type=oneshot"),
        "arkhe-health.service deve usar Type=oneshot"
    );

    let boot_unit = fs::read_to_string(systemd_dir.join("arkhe-boot-verify.service"))
        .expect("arkhe-boot-verify.service");
    assert!(
        boot_unit.contains("Type=oneshot"),
        "arkhe-boot-verify.service deve usar Type=oneshot"
    );

    let mcp_socket =
        fs::read_to_string(systemd_dir.join("arkhe-mcp.socket")).expect("arkhe-mcp.socket");
    assert!(
        mcp_socket.contains("ListenStream=8081"),
        "arkhe-mcp.socket deve escutar na porta 8081"
    );
    assert!(
        !mcp_socket.contains("ListenStream=8080"),
        "arkhe-mcp.socket não deve colidir com a porta 8080"
    );

    assert!(
        workspace_bins.contains("arkhe"),
        "workspace deve expor o binário unificado 'arkhe'; disponíveis: {:?}",
        workspace_bins
    );

    let debian_rules =
        fs::read_to_string(workspace_root.join("packaging/debian/rules")).expect("debian/rules");
    assert!(
        !debian_rules.contains("target/release/arkhe-*"),
        "packaging/debian/rules não deve usar glob inseguro target/release/arkhe-*"
    );
    assert!(
        debian_rules.contains("install -Dm755 target/release/arkhe debian/arkhe-os/usr/bin/arkhe"),
        "packaging/debian/rules deve instalar target/release/arkhe explicitamente em debian/arkhe-os/usr/bin/arkhe"
    );
    assert!(
        debian_rules.contains("install -Dm644 packaging/arkhe-os/etc/systemd/system/")
            && debian_rules.contains("debian/arkhe-os/usr/lib/systemd/system/"),
        "packaging/debian/rules deve instalar explicitamente unidades systemd com 'install -Dm644' em debian/arkhe-os/usr/lib/systemd/system/"
    );
}

fn make_temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio do sistema anterior à época Unix")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("arkhe-verify-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("falha ao criar diretório temporário de teste");
    dir
}

fn single_leaf_merkle_root(artifact: &[u8]) -> [u8; 32] {
    let digest = blake3::hash(artifact);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(digest.as_bytes());
    *hasher.finalize().as_bytes()
}

#[test]
fn arkhe_verify_artifact_subcommand_json_and_exit_codes() {
    use arkhe_os_verify::{
        AssuranceGateStatus, ExternalEvaluatorIdentity, ExternalEvaluatorRole,
        ReplicationManifestV1, ReplicationMode, INDEPENDENT_ASSURANCE_VERSION_V1,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;

    let dir = make_temp_test_dir("artifact");
    let artifact_bytes = b"arkhe-os-artifact-payload-v1";
    let artifact_path = dir.join("model.safetensors");
    fs::write(&artifact_path, artifact_bytes).expect("falha ao gravar artefato");

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let artifact_signature = signing_key.sign(artifact_bytes);
    let expected_hash = *blake3::hash(artifact_bytes).as_bytes();
    let verifying_key = signing_key.verifying_key().to_bytes();
    let root = single_leaf_merkle_root(artifact_bytes);

    let sign_manifest = |artifact_digest: [u8; 32], dep_root: [u8; 32]| -> ReplicationManifestV1 {
        let mut metrics = BTreeMap::new();
        metrics.insert("avc_composite_index".to_string(), 0.91);
        let mut manifest = ReplicationManifestV1 {
            assurance_version: INDEPENDENT_ASSURANCE_VERSION_V1.to_string(),
            criteria_satisfied: true,
            environment_digest: hex::encode([0x44u8; 32]),
            evaluator: ExternalEvaluatorIdentity {
                credential_id: "cred-cli-test-01".to_string(),
                evaluator_id: "ext-cli-test-01".to_string(),
                organization: "Independent Audit Lab".to_string(),
                process_id: "pid-cli-test-01".to_string(),
                pubkey_hex: hex::encode(verifying_key),
                role: ExternalEvaluatorRole::BlindReplicator,
            },
            expires_at: 1_700_086_400,
            replicated_artifact_digest: hex::encode(artifact_digest),
            replicated_at: 1_700_000_000,
            replicated_bundle_digest: hex::encode([0x11u8; 32]),
            replicated_dependency_root_digest: hex::encode(dep_root),
            replicated_metrics: metrics,
            replicated_verdict: AssuranceGateStatus::VerifiedInProtocolScope,
            replication_id: "rep-cli-test-001".to_string(),
            replication_mode: ReplicationMode::Blind,
            signature_hex: "0".repeat(128),
            leaf_index: 0,
            siblings: Vec::new(),
        };
        let msg = manifest
            .canonical_signing_message()
            .expect("serializar payload canônico de assinatura");
        manifest.signature_hex = hex::encode(signing_key.sign(&msg).to_bytes());
        manifest
    };

    let valid_manifest = sign_manifest(expected_hash, root);
    let evidence_path = dir.join("evidence.json");
    fs::write(
        &evidence_path,
        serde_json::to_string_pretty(&valid_manifest).expect("serializar manifesto"),
    )
    .expect("falha ao gravar evidence.json");

    // Exit code 0: VERIFIED com --evidence e --json.
    let ok_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            evidence_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify verify");
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "esperado exit 0, obtido {:?}; stdout={}, stderr={}",
        ok_out.status.code(),
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).expect("stdout deve ser JSON válido");
    assert_eq!(parsed["status"], "VERIFIED");
    assert_eq!(parsed["exit_code"], 0);
    assert_eq!(parsed["artifact"], artifact_path.to_str().unwrap());
    assert_eq!(parsed["record_hash"], hex::encode(expected_hash));
    let gates = parsed["gates"].as_array().expect("gates deve ser array");
    assert_eq!(gates.len(), 4);
    for (idx, gate) in gates.iter().enumerate() {
        assert_eq!(gate["gate_id"], idx as u64);
        assert_eq!(gate["code"], "GATE_PASS");
        assert_eq!(gate["status"], "VERIFIED");
    }

    // Exit code 0: flags explícitas (--hash, --key, --sig, --root) e saída humana pt-BR.
    let human_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .env("ARKHE_LANG", "pt-BR")
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--hash",
            &hex::encode(expected_hash),
            "--key",
            &hex::encode(verifying_key),
            "--sig",
            &hex::encode(artifact_signature.to_bytes()),
            "--root",
            &hex::encode(root),
            "--leaf-index",
            "0",
        ])
        .output()
        .expect("falha ao executar arkhe-verify verify com flags explícitas");
    assert_eq!(human_out.status.code(), Some(0));
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_stdout.contains("Resultado: VERIFIED"));
    assert!(human_stdout.contains("Código de Saída: 0"));

    // Exit code 1: erro de CLI/E/S (arquivo inexistente e argumentos ausentes).
    let io_err = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            dir.join("nao-existe.bin").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify com arquivo ausente");
    assert_eq!(io_err.status.code(), Some(1));

    let cli_err = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args(["verify", "--json"])
        .output()
        .expect("falha ao executar arkhe-verify sem alvo");
    assert_eq!(cli_err.status.code(), Some(1));

    // Exit code 1: Gate 0 (entrada vazia / malformada).
    let empty_path = dir.join("empty.bin");
    fs::write(&empty_path, b"").expect("falha ao gravar arquivo vazio");
    let gate0_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            empty_path.to_str().unwrap(),
            "--evidence",
            evidence_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify em arquivo vazio");
    assert_eq!(gate0_out.status.code(), Some(1));
    let gate0_json: serde_json::Value =
        serde_json::from_slice(&gate0_out.stdout).expect("JSON válido no Gate 0");
    assert_eq!(gate0_json["exit_code"], 1);
    assert_eq!(gate0_json["gates"][0]["code"], "GATE_EMPTY_INPUT");

    // Exit code 2: Gate 1 (digest BLAKE3 divergente).
    let bad_hash_path = dir.join("bad_hash.json");
    let bad_hash = sign_manifest([0xFFu8; 32], root);
    fs::write(
        &bad_hash_path,
        serde_json::to_string_pretty(&bad_hash).expect("serializar bad_hash"),
    )
    .expect("gravar bad_hash.json");
    let gate1_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            bad_hash_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify com hash divergente");
    assert_eq!(gate1_out.status.code(), Some(2));
    let gate1_json: serde_json::Value =
        serde_json::from_slice(&gate1_out.stdout).expect("JSON válido no Gate 1");
    assert_eq!(gate1_json["exit_code"], 2);
    assert_eq!(gate1_json["gates"][1]["code"], "GATE_HASH_MISMATCH");

    // Exit code 3: fail-closed sem evidência e assinatura Ed25519 inválida.
    let no_evidence_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args(["verify", artifact_path.to_str().unwrap(), "--json"])
        .output()
        .expect("falha ao executar arkhe-verify sem evidência");
    assert_eq!(no_evidence_out.status.code(), Some(3));
    let no_ev_json: serde_json::Value =
        serde_json::from_slice(&no_evidence_out.stdout).expect("JSON válido sem evidência");
    assert_eq!(no_ev_json["exit_code"], 3);
    assert_eq!(no_ev_json["gates"][2]["code"], "GATE_EVIDENCE_REQUIRED");

    let bad_sig_path = dir.join("bad_sig.json");
    let mut bad_sig = valid_manifest;
    bad_sig.signature_hex = hex::encode([0xAAu8; 64]);
    fs::write(
        &bad_sig_path,
        serde_json::to_string_pretty(&bad_sig).expect("serializar bad_sig"),
    )
    .expect("gravar bad_sig.json");
    let gate2_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            bad_sig_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify com assinatura inválida");
    assert_eq!(gate2_out.status.code(), Some(3));
    let gate2_json: serde_json::Value =
        serde_json::from_slice(&gate2_out.stdout).expect("JSON válido no Gate 2");
    assert_eq!(gate2_json["exit_code"], 3);
    assert_eq!(gate2_json["gates"][2]["code"], "GATE_SIGNATURE_REJECTED");

    // Exit code 4: Gate 3 (prova de inclusão Merkle inválida).
    let bad_root_path = dir.join("bad_root.json");
    let bad_root = sign_manifest(expected_hash, [0x11u8; 32]);
    fs::write(
        &bad_root_path,
        serde_json::to_string_pretty(&bad_root).expect("serializar bad_root"),
    )
    .expect("gravar bad_root.json");
    let gate3_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            artifact_path.to_str().unwrap(),
            "--evidence",
            bad_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify com raiz Merkle inválida");
    assert_eq!(gate3_out.status.code(), Some(4));
    let gate3_json: serde_json::Value =
        serde_json::from_slice(&gate3_out.stdout).expect("JSON válido no Gate 3");
    assert_eq!(gate3_json["exit_code"], 4);
    assert_eq!(
        gate3_json["gates"][3]["code"],
        "GATE_INCLUSION_PROOF_INVALID"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn arkhe_verify_mldsa65_envelope_subcommand_blocks_downgrade() {
    use arkhe_os_verify::{
        emit_ml_dsa_65_envelope, Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId,
        RECEIPT_ENVELOPE_VERSION_V1,
    };

    let dir = make_temp_test_dir("envelope");
    let payload = b"arkhe-os-cli-mldsa65-envelope-v1";
    let mmr = Some(MmrProofRef {
        root: [0x5Au8; 32],
        leaf_index: 1,
        total_leaves: 4,
    });
    let (env, pk) = emit_ml_dsa_65_envelope(
        payload,
        Fips204Context::ReceiptEnvelopeV1,
        mmr,
        &[0x65u8; 32],
    )
    .expect("emitir envelope ML-DSA-65");

    let env_path = dir.join("receipt.cbor");
    let pk_path = dir.join("pubkey.bin");
    fs::write(&env_path, env.encode_cbor()).expect("gravar receipt.cbor");
    fs::write(&pk_path, pk).expect("gravar pubkey.bin");

    // Exit code 0: envelope ML-DSA-65 válido.
    let ok_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            "--envelope",
            env_path.to_str().unwrap(),
            "--key",
            pk_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify verify --envelope");
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "esperado exit 0 para envelope ML-DSA-65 válido; stdout={}, stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).expect("stdout JSON válido");
    assert_eq!(ok_json["status"], "VERIFIED");
    assert_eq!(ok_json["exit_code"], 0);
    assert_eq!(ok_json["record_hash"], hex::encode(env.canonical_digest()));

    // Exit code 3: downgrade para Ed25519 rejeitado sob SuitePolicy::mldsa65_only().
    let downgrade_ed = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest: env.payload_digest,
        mmr_proof: mmr,
        signature: vec![0u8; 64],
    };
    let ed_path = dir.join("downgrade_ed25519.cbor");
    let ed_pk_path = dir.join("ed_pubkey.bin");
    fs::write(&ed_path, downgrade_ed.encode_cbor()).expect("gravar downgrade_ed25519.cbor");
    fs::write(&ed_pk_path, [0u8; 32]).expect("gravar ed_pubkey.bin");

    let ed_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            "--envelope",
            ed_path.to_str().unwrap(),
            "--key",
            ed_pk_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify com envelope Ed25519");
    assert_eq!(ed_out.status.code(), Some(3));
    let ed_json: serde_json::Value =
        serde_json::from_slice(&ed_out.stdout).expect("JSON válido no downgrade Ed25519");
    assert_eq!(ed_json["status"], "FAILED");
    assert_eq!(ed_json["exit_code"], 3);
    assert_eq!(ed_json["gates"][2]["code"], "GATE_SIGNATURE_REJECTED");

    // Exit code 3: chave ausente falha fechado.
    let missing_key_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args(["verify", "--envelope", env_path.to_str().unwrap(), "--json"])
        .output()
        .expect("falha ao executar arkhe-verify sem --key");
    assert_eq!(missing_key_out.status.code(), Some(3));
    let missing_key_json: serde_json::Value =
        serde_json::from_slice(&missing_key_out.stdout).expect("JSON válido sem --key");
    assert_eq!(missing_key_json["exit_code"], 3);
    assert_eq!(
        missing_key_json["gates"][2]["code"],
        "GATE_EVIDENCE_REQUIRED"
    );

    // Exit code 1: CBOR malformado falha fechado (MalformedInput).
    let malformed_path = dir.join("malformed.cbor");
    fs::write(&malformed_path, b"\xff\xfe\xfdnot-valid-cbor").expect("gravar malformed.cbor");
    let malformed_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "verify",
            "--envelope",
            malformed_path.to_str().unwrap(),
            "--key",
            pk_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar arkhe-verify com CBOR malformado");
    assert_eq!(malformed_out.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn arkhe_verify_release_manifest_subcommand_fail_closed() {
    use arkhe_os_verify::{
        is_valid_sha256_hex, sha256_hex, OsReleaseManifest, RELEASE_MANIFEST_FILENAME,
        RELEASE_MANIFEST_SCHEMA_V1,
    };

    let workspace_root: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("raiz do workspace")
        .to_path_buf();

    let dir = make_temp_test_dir("release-manifest");
    let dist_dir = dir.join("dist");
    let template_dir = workspace_root.join("release/template");

    // 1. Fail-closed: binário ausente falha sem fabricar stub sintético.
    let missing_bin = dir.join("nao-existe-arkhe-os");
    let missing_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            "generate",
            "--dist-dir",
            dist_dir.to_str().unwrap(),
            "--binary",
            missing_bin.to_str().unwrap(),
            "--template-dir",
            template_dir.to_str().unwrap(),
        ])
        .output()
        .expect("falha ao executar release-manifest generate com binário ausente");
    assert_eq!(missing_out.status.code(), Some(1));
    assert!(
        !dist_dir.join("arkhe-node").exists(),
        "stub sintético não pode ser criado em falha fail-closed"
    );

    // 2. Fail-closed: binário stub sintético é rejeitado explicitamente.
    let mock_bin = dir.join("mock-arkhe-os");
    fs::write(&mock_bin, b"#!/bin/sh\necho 'Arkhe Node Release Binary'\n")
        .expect("gravar stub sintético");
    let mock_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            "generate",
            "--dist-dir",
            dist_dir.to_str().unwrap(),
            "--binary",
            mock_bin.to_str().unwrap(),
        ])
        .output()
        .expect("falha ao executar release-manifest generate com stub sintético");
    assert_eq!(mock_out.status.code(), Some(1));

    // 3. Geração válida com binário real e template de release.
    let real_bin = dir.join("arkhe-os-bin");
    let bin_payload = b"\x7fELF-arkhe-os-release-test-payload-v1";
    fs::write(&real_bin, bin_payload).expect("gravar binário de teste");
    let expected_node_sha = sha256_hex(bin_payload);

    let gen_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            "generate",
            "--dist-dir",
            dist_dir.to_str().unwrap(),
            "--binary",
            real_bin.to_str().unwrap(),
            "--template-dir",
            template_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar release-manifest generate");
    assert_eq!(
        gen_out.status.code(),
        Some(0),
        "release-manifest generate falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&gen_out.stdout),
        String::from_utf8_lossy(&gen_out.stderr)
    );

    let manifest: OsReleaseManifest =
        serde_json::from_slice(&gen_out.stdout).expect("stdout deve ser OsReleaseManifest válido");
    assert_eq!(manifest.schema_version, RELEASE_MANIFEST_SCHEMA_V1);
    assert!(is_valid_sha256_hex(&manifest.manifest_sha256));
    let node_entry = manifest
        .node_binary_entry()
        .expect("arkhe-node presente no manifesto");
    assert_eq!(node_entry.sha256, expected_node_sha);
    assert_eq!(node_entry.size_bytes, bin_payload.len() as u64);

    // Proveniência deve conter o SHA-256 real e nunca o placeholder histórico.
    let prov_text =
        fs::read_to_string(dist_dir.join("arkhe-node.provenance")).expect("ler provenance");
    assert!(prov_text.contains(&expected_node_sha));
    assert!(!prov_text.contains("deterministic-release-build"));

    // 4. Verificação bem-sucedida em diretório intacto.
    let ver_ok = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            "verify",
            "--dist-dir",
            dist_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar release-manifest verify");
    assert_eq!(ver_ok.status.code(), Some(0));
    let ver_ok_json: serde_json::Value =
        serde_json::from_slice(&ver_ok.stdout).expect("JSON válido em verify");
    assert_eq!(ver_ok_json["status"], "VERIFIED");
    assert_eq!(ver_ok_json["exit_code"], 0);
    assert_eq!(ver_ok_json["artifacts_verified"], manifest.artifacts.len());

    // 5. Fail-closed: adulteração do binário retorna exit code 2 (HashMismatch).
    fs::write(dist_dir.join("arkhe-node"), b"adulterated-bytes").expect("adulterar arkhe-node");
    let tampered_bin_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            "verify",
            "--dist-dir",
            dist_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar verify em binário adulterado");
    assert_eq!(tampered_bin_out.status.code(), Some(2));
    let tampered_bin_json: serde_json::Value =
        serde_json::from_slice(&tampered_bin_out.stdout).expect("JSON válido em falha");
    assert_eq!(tampered_bin_json["status"], "FAILED");
    assert_eq!(tampered_bin_json["exit_code"], 2);

    // Restaura binário e verifica fail-closed em proveniência adulterada.
    fs::write(dist_dir.join("arkhe-node"), bin_payload).expect("restaurar arkhe-node");
    let orig_prov = prov_text.clone();
    fs::write(
        dist_dir.join("arkhe-node.provenance"),
        orig_prov.replace(&expected_node_sha, "deterministic-release-build"),
    )
    .expect("adulterar provenance");
    let tampered_prov_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            "verify",
            "--dist-dir",
            dist_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar verify em provenance adulterada");
    assert_eq!(tampered_prov_out.status.code(), Some(2));
    fs::write(dist_dir.join("arkhe-node.provenance"), &orig_prov).expect("restaurar provenance");

    // 6. Fail-closed: adulteração do manifesto JSON rejeitada.
    let manifest_path = dist_dir.join(RELEASE_MANIFEST_FILENAME);
    let orig_manifest = fs::read_to_string(&manifest_path).expect("ler release-manifest.json");
    fs::write(
        &manifest_path,
        orig_manifest.replace(&expected_node_sha, "deterministic-release-build"),
    )
    .expect("adulterar release-manifest.json");
    let tampered_manifest_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            "verify",
            "--dist-dir",
            dist_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("falha ao executar verify em manifesto adulterado");
    assert_eq!(tampered_manifest_out.status.code(), Some(1));

    // 7. Wrapper fino scripts/generate-release-manifest.sh funciona com binário real
    // e falha fechado quando o binário não existe.
    let wrapper_dist = dir.join("wrapper-dist");
    let wrapper_ok = Command::new("bash")
        .current_dir(&workspace_root)
        .env("ARKHE_VERIFY_BIN", env!("CARGO_BIN_EXE_arkhe-verify"))
        .env("ARKHE_NODE_BINARY", &real_bin)
        .args([
            "scripts/generate-release-manifest.sh",
            wrapper_dist.to_str().unwrap(),
        ])
        .output()
        .expect("falha ao executar wrapper generate-release-manifest.sh");
    assert!(
        wrapper_ok.status.success(),
        "wrapper falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&wrapper_ok.stdout),
        String::from_utf8_lossy(&wrapper_ok.stderr)
    );
    assert!(wrapper_dist.join(RELEASE_MANIFEST_FILENAME).is_file());

    let wrapper_fail = Command::new("bash")
        .current_dir(&workspace_root)
        .env("ARKHE_VERIFY_BIN", env!("CARGO_BIN_EXE_arkhe-verify"))
        .env("ARKHE_NODE_BINARY", &missing_bin)
        .args([
            "scripts/generate-release-manifest.sh",
            dir.join("wrapper-fail-dist").to_str().unwrap(),
        ])
        .output()
        .expect("falha ao executar wrapper fail-closed");
    assert!(
        !wrapper_fail.status.success(),
        "wrapper deve falhar fechado quando ARKHE_NODE_BINARY não existe"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn workspace_root_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("raiz do workspace")
        .to_path_buf()
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn compute_sha256_hex(path: &Path) -> String {
    let output = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("falha ao executar sha256sum");
    assert!(
        output.status.success(),
        "sha256sum falhou para {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let digest = stdout
        .split_whitespace()
        .next()
        .expect("saída vazia de sha256sum")
        .to_string();
    assert!(
        is_valid_sha256_hex(&digest),
        "digest SHA-256 inválido retornado por sha256sum: {digest}"
    );
    digest
}

fn validate_release_manifest_contract(
    manifest_bytes: &[u8],
    manifest: &serde_json::Value,
    provenance_raw: &str,
    provenance: &serde_json::Value,
    sbom: &serde_json::Value,
    sha256sums: &str,
    dist_dir: &Path,
) {
    let manifest_raw = String::from_utf8_lossy(manifest_bytes);
    assert!(
        !manifest_raw.contains("deterministic-release-build"),
        "release-manifest.json não pode conter placeholder 'deterministic-release-build'"
    );
    assert_eq!(
        manifest["schema_version"].as_str(),
        Some(arkhe_os_verify::OS_RELEASE_MANIFEST_VERSION_V1),
        "release-manifest.json deve usar schema_version canônico"
    );

    let targets = manifest["targets"]
        .as_array()
        .expect("release-manifest.json deve conter array 'targets'");
    assert_eq!(
        targets.len(),
        6,
        "release-manifest.json deve cobrir todos os 6 targets OS-level obrigatórios"
    );

    let mut manifest_digests = std::collections::BTreeMap::new();
    for target in targets {
        let artifacts = target["artifacts"]
            .as_array()
            .expect("cada target deve declarar array 'artifacts'");
        assert!(
            !artifacts.is_empty(),
            "lista de artefatos do target não pode ser vazia"
        );
        for artifact in artifacts {
            let rel_path = artifact["path"]
                .as_str()
                .expect("cada artefato deve declarar 'path'");
            let digest = artifact["sha256"]
                .as_str()
                .expect("cada artefato deve declarar 'sha256'");
            let size_bytes = artifact["size_bytes"]
                .as_u64()
                .expect("cada artefato deve declarar 'size_bytes'");
            assert!(
                is_valid_sha256_hex(digest),
                "artefato '{rel_path}' possui sha256 inválido (esperado 64 chars hex): '{digest}'"
            );
            assert!(size_bytes > 0, "artefato vazio detectado em '{rel_path}'");
            let full_path = dist_dir.join(rel_path);
            assert!(
                full_path.is_file(),
                "artefato '{}' declarado no manifesto não existe em {}",
                rel_path,
                full_path.display()
            );
            let disk_bytes = fs::read(&full_path)
                .unwrap_or_else(|e| panic!("falha ao ler artefato '{rel_path}': {e}"));
            assert_eq!(size_bytes, disk_bytes.len() as u64);
            let real_digest = compute_sha256_hex(&full_path);
            assert_eq!(
                digest, real_digest,
                "digest SHA-256 divergente para artefato '{rel_path}'"
            );
            manifest_digests.insert(rel_path.to_string(), digest.to_string());
        }
    }

    let required_artifacts = [
        "bin/arkhe",
        "bin/arkhe-tui",
        "bin/arkhe-os",
        "bin/arkhe-mcp",
        "bin/arkhe-verify",
        "bin/arkhe-wormgraph",
        "arkverify.wasm",
        "bindings/c/arkhe_ffi.h",
        "bindings/python/arkhe_ffi.py",
    ];
    for required in required_artifacts {
        assert!(
            manifest_digests.contains_key(required),
            "artefato obrigatório '{required}' ausente em release-manifest.json; presentes: {:?}",
            manifest_digests.keys().collect::<Vec<_>>()
        );
    }

    assert!(
        !provenance_raw.contains("deterministic-release-build"),
        "release-manifest.provenance.json não pode conter placeholder 'deterministic-release-build'"
    );
    let subjects = provenance["subject"]
        .as_array()
        .expect("release-manifest.provenance.json deve conter array 'subject'");
    assert!(
        !subjects.is_empty(),
        "release-manifest.provenance.json deve conter ao menos um subject com digest SHA-256 real"
    );
    let expected_manifest_sha256 =
        arkhe_os_verify::Sha256ReleaseManifestVerifier::sha256_hex(manifest_bytes);
    let provenance_manifest_sha256 = subjects[0]["digest"]["sha256"]
        .as_str()
        .expect("subject[0].digest.sha256 ausente");
    assert_eq!(
        provenance_manifest_sha256, expected_manifest_sha256,
        "provenance deve registrar o SHA-256 real de release-manifest.json"
    );
    for subject in subjects {
        let name = subject["name"]
            .as_str()
            .expect("subject em provenance deve ter 'name'");
        let digest = subject["digest"]["sha256"]
            .as_str()
            .expect("subject em provenance deve ter 'digest.sha256'");
        assert!(
            is_valid_sha256_hex(digest),
            "subject '{name}' em provenance possui sha256 inválido: '{digest}'"
        );
        if let Some(expected) = manifest_digests.get(name) {
            assert_eq!(
                digest, expected,
                "digest em release-manifest.provenance.json difere do digest real para '{name}'"
            );
        }
    }

    assert_eq!(
        sbom["bomFormat"].as_str(),
        Some("CycloneDX"),
        "release-manifest.sbom.json deve usar bomFormat=CycloneDX"
    );
    assert_eq!(
        sbom["specVersion"].as_str(),
        Some("1.4"),
        "release-manifest.sbom.json deve usar specVersion=1.4"
    );
    let components = sbom["components"].as_array().expect(
        "release-manifest.sbom.json deve conter array 'components' derivado de cargo metadata",
    );
    assert!(
        !components.is_empty(),
        "release-manifest.sbom.json deve listar componentes reais do workspace Cargo"
    );
    assert!(
        components
            .iter()
            .any(|c| c["name"].as_str() == Some("arkhe-os-verify")),
        "release-manifest.sbom.json deve incluir o crate 'arkhe-os-verify' obtido de cargo metadata"
    );

    assert!(
        !sha256sums.trim().is_empty(),
        "SHA256SUMS não pode estar vazio"
    );
    for required in required_artifacts {
        let expected_line = format!("{}  {required}", manifest_digests[required]);
        assert!(
            sha256sums.lines().any(|line| line.trim() == expected_line),
            "SHA256SUMS deve conter entrada exata '{expected_line}'"
        );
    }
    let expected_manifest_line = format!("{expected_manifest_sha256}  release-manifest.json");
    assert!(
        sha256sums
            .lines()
            .any(|line| line.trim() == expected_manifest_line),
        "SHA256SUMS deve conter entrada exata '{expected_manifest_line}'"
    );

    let check_out = Command::new("sha256sum")
        .args(["-c", "SHA256SUMS"])
        .current_dir(dist_dir)
        .output()
        .expect("falha ao executar sha256sum -c SHA256SUMS");
    assert!(
        check_out.status.success(),
        "sha256sum -c SHA256SUMS falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
}

#[test]
fn packaging_contracts_forbid_fail_open_and_forced_demo() {
    let workspace_root = workspace_root_dir();

    let debian_rules = fs::read_to_string(workspace_root.join("packaging/debian/rules"))
        .expect("falha ao ler packaging/debian/rules");
    assert!(
        !debian_rules.contains("|| true"),
        "packaging/debian/rules não pode mascarar falhas de cópia com '|| true'"
    );
    assert!(
        !debian_rules.contains("2>/dev/null"),
        "packaging/debian/rules não pode silenciar erros com '2>/dev/null'"
    );
    assert!(
        debian_rules.contains("--locked"),
        "packaging/debian/rules deve compilar com --locked"
    );
    assert!(
        !debian_rules.contains("target/release/arkhe-*"),
        "packaging/debian/rules não deve usar glob inseguro target/release/arkhe-*"
    );
    assert!(
        debian_rules.contains("install -Dm755"),
        "packaging/debian/rules deve instalar binários explicitamente com 'install -Dm755'"
    );
    assert!(
        debian_rules.contains("install -Dm644"),
        "packaging/debian/rules deve instalar unidades systemd explicitamente com 'install -Dm644'"
    );
    for bin in [
        "arkhe",
        "arkhe-os",
        "arkhe-mcp",
        "arkhe-verify",
        "arkhe-tui",
        "arkhe-wormgraph",
    ] {
        let install_bin =
            format!("install -Dm755 target/release/{bin} debian/arkhe-os/usr/bin/{bin}");
        assert!(
            debian_rules.contains(&install_bin),
            "packaging/debian/rules deve instalar explicitamente '{install_bin}'"
        );
    }
    for unit in [
        "arkhe-boot-verify.service",
        "arkhe-boot-verify.target",
        "arkhe-health.service",
        "arkhe-health.timer",
        "arkhe-mcp.service",
        "arkhe-mcp.socket",
        "arkhe-verify.service",
        "arkhe-wormgraph.service",
    ] {
        let install_unit = format!(
            "install -Dm644 packaging/arkhe-os/etc/systemd/system/{unit} debian/arkhe-os/usr/lib/systemd/system/{unit}"
        );
        assert!(
            debian_rules.contains(&install_unit),
            "packaging/debian/rules deve instalar explicitamente a unidade systemd '{unit}'"
        );
    }

    let debian_copyright = fs::read_to_string(workspace_root.join("packaging/debian/copyright"))
        .expect("falha ao ler packaging/debian/copyright");
    assert!(
        debian_copyright.contains("Source: https://github.com/rafael-arkhe/arkhe-os"),
        "packaging/debian/copyright deve declarar Source: https://github.com/rafael-arkhe/arkhe-os"
    );
    assert!(
        !debian_copyright.contains("https://github.com/arkhe/os"),
        "packaging/debian/copyright não deve usar URL legada https://github.com/arkhe/os"
    );
    assert!(
        debian_copyright.contains("License: AGPL-3.0-only"),
        "packaging/debian/copyright deve declarar License: AGPL-3.0-only"
    );
    assert!(
        !debian_copyright.contains("Apache-2.0") && !debian_copyright.contains("MIT"),
        "packaging/debian/copyright não deve declarar licenças legadas Apache-2.0 ou MIT"
    );

    let appimage =
        fs::read_to_string(workspace_root.join("packaging/appimage/AppImageBuilder.yml"))
            .expect("falha ao ler packaging/appimage/AppImageBuilder.yml");
    assert!(
        !appimage.contains("--demo"),
        "packaging/appimage/AppImageBuilder.yml não pode forçar '--demo' como modo único de produção"
    );
    for bin in [
        "arkhe",
        "arkhe-tui",
        "arkhe-os",
        "arkhe-mcp",
        "arkhe-verify",
    ] {
        assert!(
            appimage.contains(bin),
            "packaging/appimage/AppImageBuilder.yml deve empacotar o binário real '{bin}'"
        );
    }
    assert!(
        appimage.contains("--version") || appimage.contains("--help"),
        "packaging/appimage/AppImageBuilder.yml deve manter compatibilidade com smoke test --version/--help"
    );

    let script = fs::read_to_string(workspace_root.join("scripts/generate-release-manifest.sh"))
        .expect("falha ao ler scripts/generate-release-manifest.sh");
    assert!(
        !script.contains("Arkhe Node Release Binary"),
        "scripts/generate-release-manifest.sh não pode gerar shell script mock"
    );
    assert!(
        !script.contains("deterministic-release-build"),
        "scripts/generate-release-manifest.sh não pode emitir placeholder 'deterministic-release-build'"
    );
}

#[cfg(unix)]
fn write_executable_stub(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).expect("falha ao gravar executável de teste");
    let mut perms = fs::metadata(path)
        .expect("falha ao ler permissões")
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("falha ao marcar executável de teste");
}

#[cfg(unix)]
#[test]
fn release_manifest_script_is_fail_closed_and_computes_real_sha256() {
    let workspace_root = workspace_root_dir();
    let script_path = workspace_root.join("scripts/generate-release-manifest.sh");

    // 1. Falha fechada quando nenhum binário obrigatório existe no diretório de binários.
    let empty_workdir = make_temp_test_dir("manifest-empty");
    let empty_bin_dir = empty_workdir.join("target/release");
    fs::create_dir_all(&empty_bin_dir).expect("falha ao criar diretório vazio de binários");
    let empty_dist = empty_workdir.join("dist");
    let missing_out = Command::new("bash")
        .arg(&script_path)
        .arg(&empty_dist)
        .env("ARKHE_BIN_DIR", &empty_bin_dir)
        .current_dir(&empty_workdir)
        .output()
        .expect("falha ao executar generate-release-manifest.sh em diretório vazio");
    assert!(
        !missing_out.status.success(),
        "generate-release-manifest.sh deve falhar fechado (exit != 0) sem binários obrigatórios; stdout={}, stderr={}",
        String::from_utf8_lossy(&missing_out.stdout),
        String::from_utf8_lossy(&missing_out.stderr)
    );
    assert!(
        !empty_dist.join("arkhe-node").exists(),
        "não deve gerar shell script mock arkhe-node quando binários estão ausentes"
    );
    assert!(
        !empty_dist.join("release-manifest.json").exists(),
        "não deve gerar release-manifest.json quando binários obrigatórios estão ausentes"
    );
    let _ = fs::remove_dir_all(&empty_workdir);

    // 2. Falha fechada quando apenas parte dos binários obrigatórios existe (falta arkhe-verify).
    let partial_workdir = make_temp_test_dir("manifest-partial");
    let partial_bin_dir = partial_workdir.join("target/release");
    fs::create_dir_all(&partial_bin_dir).expect("falha ao criar target/release parcial");
    for bin in [
        "arkhe",
        "arkhe-tui",
        "arkhe-os",
        "arkhe-mcp",
        "arkhe-wormgraph",
    ] {
        write_executable_stub(&partial_bin_dir.join(bin), "#!/bin/sh\nexit 0\n");
    }
    let partial_out = Command::new("bash")
        .arg(&script_path)
        .arg(partial_workdir.join("dist"))
        .env("ARKHE_BIN_DIR", &partial_bin_dir)
        .current_dir(&partial_workdir)
        .output()
        .expect("falha ao executar generate-release-manifest.sh com binários parciais");
    assert!(
        !partial_out.status.success(),
        "generate-release-manifest.sh deve falhar fechado se qualquer binário obrigatório estiver ausente"
    );
    let _ = fs::remove_dir_all(&partial_workdir);

    // 3. Geração válida com digests SHA-256 reais quando todos os binários obrigatórios existem.
    let valid_workdir = make_temp_test_dir("manifest-valid");
    let valid_bin_dir = valid_workdir.join("target/release");
    fs::create_dir_all(&valid_bin_dir).expect("falha ao criar target/release válido");
    fs::copy(
        env!("CARGO_BIN_EXE_arkhe-verify"),
        valid_bin_dir.join("arkhe-verify"),
    )
    .expect("falha ao copiar binário real arkhe-verify");
    for bin in ["arkhe", "arkhe-tui", "arkhe-os", "arkhe-wormgraph"] {
        write_executable_stub(
            &valid_bin_dir.join(bin),
            &format!("#!/bin/sh\necho '{bin} ok'\nexit 0\n"),
        );
    }
    write_executable_stub(
        &valid_bin_dir.join("arkhe-mcp"),
        "#!/bin/sh\nprintf '{\"jsonrpc\":\"2.0\",\"id\":\"smoke\",\"result\":{}}\\n'\n",
    );

    let valid_dist = valid_workdir.join("dist");
    let ok_out = Command::new("bash")
        .arg(&script_path)
        .arg(&valid_dist)
        .env("ARKHE_BIN_DIR", &valid_bin_dir)
        .env("SOURCE_DATE_EPOCH", "1766534400")
        .current_dir(&valid_workdir)
        .output()
        .expect("falha ao executar generate-release-manifest.sh com binários presentes");
    assert!(
        ok_out.status.success(),
        "generate-release-manifest.sh falhou com binários presentes: stdout={}, stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let manifest_bytes =
        fs::read(valid_dist.join("release-manifest.json")).expect("release-manifest.json ausente");
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .expect("release-manifest.json deve ser JSON válido");

    let provenance_raw = fs::read_to_string(valid_dist.join("release-manifest.provenance.json"))
        .expect("release-manifest.provenance.json ausente");
    let provenance: serde_json::Value = serde_json::from_str(&provenance_raw)
        .expect("release-manifest.provenance.json deve ser JSON válido");

    let sbom_raw = fs::read_to_string(valid_dist.join("release-manifest.sbom.json"))
        .expect("release-manifest.sbom.json ausente");
    let sbom: serde_json::Value =
        serde_json::from_str(&sbom_raw).expect("release-manifest.sbom.json deve ser JSON válido");

    let sha256sums = fs::read_to_string(valid_dist.join("SHA256SUMS")).expect("SHA256SUMS ausente");

    validate_release_manifest_contract(
        &manifest_bytes,
        &manifest,
        &provenance_raw,
        &provenance,
        &sbom,
        &sha256sums,
        &valid_dist,
    );

    // 4. Modo release com assinatura obrigatória sem ferramenta cosign deve falhar fechado.
    let sign_dist = valid_workdir.join("dist-sign");
    let sign_out = Command::new("bash")
        .arg(&script_path)
        .arg(&sign_dist)
        .env("ARKHE_BIN_DIR", &valid_bin_dir)
        .env("ARKHE_RELEASE_SIGNING_REQUIRED", "1")
        .env("ARKHE_COSIGN_BIN", "/nonexistent/cosign")
        .current_dir(&valid_workdir)
        .output()
        .expect("falha ao executar generate-release-manifest.sh em modo assinatura");
    assert!(
        !sign_out.status.success(),
        "generate-release-manifest.sh deve falhar fechado em modo release sem cosign/chave"
    );

    let _ = fs::remove_dir_all(&valid_workdir);
}

#[test]
fn packaging_recipes_cover_cli_tui_daemons_mcp_and_systemd() {
    let workspace_root = workspace_root_dir();

    let apkbuild = fs::read_to_string(workspace_root.join("packaging/alpine/APKBUILD"))
        .expect("ler packaging/alpine/APKBUILD");
    let pkgbuild = fs::read_to_string(workspace_root.join("packaging/arch/PKGBUILD"))
        .expect("ler packaging/arch/PKGBUILD");
    let rpm_spec = fs::read_to_string(workspace_root.join("packaging/rpm/arkhe-os.spec"))
        .expect("ler packaging/rpm/arkhe-os.spec");
    let nix_pkg = fs::read_to_string(workspace_root.join("packaging/nix/arkhe-os.nix"))
        .expect("ler packaging/nix/arkhe-os.nix");
    let debian_rules = fs::read_to_string(workspace_root.join("packaging/debian/rules"))
        .expect("ler packaging/debian/rules");
    let debian_copyright = fs::read_to_string(workspace_root.join("packaging/debian/copyright"))
        .expect("ler packaging/debian/copyright");
    let appimage =
        fs::read_to_string(workspace_root.join("packaging/appimage/AppImageBuilder.yml"))
            .expect("ler packaging/appimage/AppImageBuilder.yml");

    for (name, content) in [
        ("APKBUILD", &apkbuild),
        ("PKGBUILD", &pkgbuild),
        ("arkhe-os.spec", &rpm_spec),
    ] {
        assert!(
            content.contains("AGPL-3.0-only"),
            "{name} deve declarar licença AGPL-3.0-only"
        );
        assert!(
            content.contains("https://github.com/rafael-arkhe/arkhe-os"),
            "{name} deve declarar URL canônica https://github.com/rafael-arkhe/arkhe-os"
        );
        assert!(
            content.contains("--locked"),
            "{name} deve compilar com --locked"
        );
        assert!(
            !content.contains("|| true"),
            "{name} não deve mascarar falhas com '|| true'"
        );
        assert!(
            !content.contains("2>/dev/null"),
            "{name} não deve silenciar erros com '2>/dev/null'"
        );
        assert!(
            content.contains("install -Dm755"),
            "{name} deve instalar binários explicitamente com 'install -Dm755'"
        );
        for required in [
            "arkhe",
            "arkhe-tui",
            "arkhe-mcp",
            "arkhe-os",
            "arkhe-verify",
            "arkhe-wormgraph",
            "packaging/arkhe-os/etc/systemd/system/*",
        ] {
            assert!(
                content.contains(required),
                "{name} deve cobrir '{required}'"
            );
        }
    }

    assert!(
        !rpm_spec.contains("Apache-2.0") && !rpm_spec.contains("MIT"),
        "arkhe-os.spec não deve declarar licenças legadas Apache-2.0/MIT"
    );
    assert!(
        !rpm_spec.contains("https://github.com/arkhe/os"),
        "arkhe-os.spec não deve usar URL legada https://github.com/arkhe/os"
    );
    assert!(
        rpm_spec.contains("cargo build --release --workspace --locked"),
        "arkhe-os.spec deve compilar com cargo build --release --workspace --locked"
    );
    for rpm_file in [
        "/usr/bin/arkhe\n",
        "/usr/bin/arkhe-tui\n",
        "/usr/bin/arkhe-mcp\n",
        "/usr/bin/arkhe-os\n",
        "/usr/bin/arkhe-verify\n",
        "/usr/bin/arkhe-wormgraph\n",
        "/usr/lib/systemd/system/arkhe-*",
    ] {
        assert!(
            rpm_spec.contains(rpm_file),
            "arkhe-os.spec deve declarar entrada explícita '{rpm_file}' em %files"
        );
    }

    assert!(
        nix_pkg.contains("homepage = \"https://github.com/rafael-arkhe/arkhe-os\";"),
        "arkhe-os.nix deve declarar homepage canônica https://github.com/rafael-arkhe/arkhe-os"
    );
    assert!(
        nix_pkg.contains("license = licenses.agpl3Only;"),
        "arkhe-os.nix deve declarar licença licenses.agpl3Only"
    );
    assert!(
        !nix_pkg.contains("asl20")
            && !nix_pkg.contains(" mit ")
            && !nix_pkg.contains("https://github.com/arkhe/os"),
        "arkhe-os.nix não deve conter licença ou URL legada"
    );

    assert!(
        debian_rules.contains("cargo build --release --workspace --locked"),
        "packaging/debian/rules deve compilar com cargo build --release --workspace --locked"
    );
    assert!(
        !debian_rules.contains("|| true"),
        "packaging/debian/rules não deve mascarar falhas com '|| true'"
    );
    assert!(
        !debian_rules.contains("2>/dev/null"),
        "packaging/debian/rules não deve silenciar erros com '2>/dev/null'"
    );
    assert!(
        !debian_rules.contains("target/release/arkhe-*"),
        "packaging/debian/rules não deve usar glob inseguro target/release/arkhe-*"
    );
    for bin in [
        "arkhe",
        "arkhe-tui",
        "arkhe-mcp",
        "arkhe-os",
        "arkhe-verify",
        "arkhe-wormgraph",
    ] {
        let install_bin =
            format!("install -Dm755 target/release/{bin} debian/arkhe-os/usr/bin/{bin}");
        assert!(
            debian_rules.contains(&install_bin),
            "packaging/debian/rules deve instalar explicitamente '{install_bin}'"
        );
    }
    for unit in [
        "arkhe-boot-verify.service",
        "arkhe-boot-verify.target",
        "arkhe-health.service",
        "arkhe-health.timer",
        "arkhe-mcp.service",
        "arkhe-mcp.socket",
        "arkhe-verify.service",
        "arkhe-wormgraph.service",
    ] {
        let install_unit = format!(
            "install -Dm644 packaging/arkhe-os/etc/systemd/system/{unit} debian/arkhe-os/usr/lib/systemd/system/{unit}"
        );
        assert!(
            debian_rules.contains(&install_unit),
            "packaging/debian/rules deve instalar explicitamente a unidade systemd '{unit}'"
        );
    }

    assert!(
        debian_copyright.contains("Source: https://github.com/rafael-arkhe/arkhe-os"),
        "packaging/debian/copyright deve declarar Source canônica https://github.com/rafael-arkhe/arkhe-os"
    );
    assert!(
        debian_copyright.contains("License: AGPL-3.0-only"),
        "packaging/debian/copyright deve declarar licença AGPL-3.0-only"
    );
    assert!(
        !debian_copyright.contains("Apache-2.0")
            && !debian_copyright.contains("MIT")
            && !debian_copyright.contains("https://github.com/arkhe/os"),
        "packaging/debian/copyright não deve conter licença ou URL legada"
    );

    for required in [
        "--locked",
        "arkhe",
        "arkhe-tui",
        "arkhe-mcp",
        "arkhe-verify",
        "exec: usr/bin/arkhe-tui",
    ] {
        assert!(
            appimage.contains(required),
            "AppImageBuilder.yml deve cobrir '{required}'"
        );
    }
}

#[test]
fn os_release_manifest_fails_closed_when_any_target_or_sha256_is_removed() {
    use arkhe_os_verify::{
        OsReleaseArtifact, OsReleaseManifestV1, OsReleaseTarget, OsReleaseTargetEntry,
        Sha256ReleaseManifestVerifier, SmokeTestRecord, SmokeTestStatus, OS_RELEASE_LOOP_ID,
        OS_RELEASE_MANIFEST_VERSION_V1, REQUIRED_OS_RELEASE_TARGETS,
    };

    let workspace_root = workspace_root_dir();
    let dir = make_temp_test_dir("os-release-manifest");

    let stage_file = |src: &Path, rel_dst: &str| -> OsReleaseArtifact {
        let dst = dir.join(rel_dst);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("criar diretório destino");
        }
        let bytes = fs::read(src).expect("ler artefato de origem");
        fs::write(&dst, &bytes).expect("gravar artefato no diretório de release");
        OsReleaseArtifact {
            name: Path::new(rel_dst)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(rel_dst)
                .to_string(),
            path: rel_dst.to_string(),
            sha256: Sha256ReleaseManifestVerifier::sha256_hex(&bytes),
            size_bytes: bytes.len() as u64,
        }
    };

    let apkbuild_art = stage_file(
        &workspace_root.join("packaging/alpine/APKBUILD"),
        "packaging/alpine/APKBUILD",
    );
    let appimage_art = stage_file(
        &workspace_root.join("packaging/appimage/AppImageBuilder.yml"),
        "packaging/appimage/AppImageBuilder.yml",
    );
    let pkgbuild_art = stage_file(
        &workspace_root.join("packaging/arch/PKGBUILD"),
        "packaging/arch/PKGBUILD",
    );

    let mut systemd_arts = Vec::new();
    for entry in fs::read_dir(workspace_root.join("packaging/arkhe-os/etc/systemd/system"))
        .expect("listar unidades systemd")
    {
        let path = entry.expect("entrada systemd").path();
        if path.is_file() {
            let fname = path.file_name().unwrap().to_str().unwrap();
            systemd_arts.push(stage_file(&path, &format!("packaging/systemd/{fname}")));
        }
    }
    assert!(
        systemd_arts.len() >= 5,
        "esperado ao menos 5 unidades systemd"
    );

    let verify_bin = PathBuf::from(env!("CARGO_BIN_EXE_arkhe-verify"));
    let cli_art = stage_file(&verify_bin, "bin/arkhe-verify");
    let mcp_art = stage_file(
        &workspace_root.join("crates/arkhe-ai-mcp/Cargo.toml"),
        "packaging/mcp/Cargo.toml",
    );

    let valid_manifest = OsReleaseManifestV1 {
        schema_version: OS_RELEASE_MANIFEST_VERSION_V1.to_string(),
        loop_id: OS_RELEASE_LOOP_ID.to_string(),
        release_version: "0.1.0".to_string(),
        generated_at_utc: "2026-12-23T00:00:00Z".to_string(),
        targets: vec![
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Apkbuild,
                artifacts: vec![apkbuild_art],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "sh -n packaging/alpine/APKBUILD".to_string(),
                    summary: "APKBUILD validado".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::AppImage,
                artifacts: vec![appimage_art],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "yaml check AppImageBuilder.yml".to_string(),
                    summary: "AppImageBuilder.yml validado".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Pkgbuild,
                artifacts: vec![pkgbuild_art],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "bash -n packaging/arch/PKGBUILD".to_string(),
                    summary: "PKGBUILD validado".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Systemd,
                artifacts: systemd_arts,
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "systemd unit check".to_string(),
                    summary: "Unidades systemd validadas".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Cli,
                artifacts: vec![cli_art],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "arkhe-verify --health".to_string(),
                    summary: "CLI verificada".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Mcp,
                artifacts: vec![mcp_art],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "arkhe-mcp --stdio ping".to_string(),
                    summary: "MCP verificado".to_string(),
                },
            },
        ],
    };

    let manifest_path = dir.join("release-manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&valid_manifest).expect("serializar manifesto"),
    )
    .expect("gravar manifesto válido");

    // Manifesto completo deve passar com exit code 0 via binário real arkhe-verify.
    let ok_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            manifest_path.to_str().unwrap(),
            "--base-dir",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe-verify release-manifest");
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "manifesto válido deveria passar; stdout={}, stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).expect("stdout JSON válido");
    assert_eq!(ok_json["status"], "VERIFIED");
    assert_eq!(ok_json["verified_targets"].as_array().unwrap().len(), 6);

    // "Se eu deletar isto, qual teste falha?" — remover qualquer um dos 6 targets falha fechado.
    for removed_target in REQUIRED_OS_RELEASE_TARGETS {
        let mut mutated = valid_manifest.clone();
        mutated
            .targets
            .retain(|entry| entry.target != removed_target);
        let mutated_path = dir.join(format!("missing-{}.json", removed_target.as_str()));
        fs::write(
            &mutated_path,
            serde_json::to_string_pretty(&mutated).expect("serializar mutação"),
        )
        .expect("gravar manifesto mutado");

        let out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
            .args([
                "release-manifest",
                mutated_path.to_str().unwrap(),
                "--base-dir",
                dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("executar arkhe-verify em manifesto sem target");
        assert_ne!(
            out.status.code(),
            Some(0),
            "remover target '{}' deveria falhar fechado",
            removed_target.as_str()
        );
    }

    // Corromper ou remover validação SHA-256 falha fechado (exit code 2 = HashMismatch).
    let mut bad_sha = valid_manifest.clone();
    bad_sha.targets[0].artifacts[0].sha256 = "0".repeat(64);
    let bad_sha_path = dir.join("bad-sha256.json");
    fs::write(
        &bad_sha_path,
        serde_json::to_string_pretty(&bad_sha).expect("serializar bad_sha"),
    )
    .expect("gravar bad-sha256.json");
    let bad_sha_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            bad_sha_path.to_str().unwrap(),
            "--base-dir",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe-verify com SHA-256 divergente");
    assert_eq!(
        bad_sha_out.status.code(),
        Some(2),
        "SHA-256 divergente deve retornar exit code 2 (HashMismatch)"
    );

    // Smoke test não aprovado (failed/skipped) também falha fechado.
    let mut failed_smoke = valid_manifest;
    failed_smoke.targets[5].smoke_test.status = SmokeTestStatus::Failed;
    let failed_smoke_path = dir.join("failed-smoke.json");
    fs::write(
        &failed_smoke_path,
        serde_json::to_string_pretty(&failed_smoke).expect("serializar failed_smoke"),
    )
    .expect("gravar failed-smoke.json");
    let failed_smoke_out = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .args([
            "release-manifest",
            failed_smoke_path.to_str().unwrap(),
            "--base-dir",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe-verify com smoke test falho");
    assert_ne!(
        failed_smoke_out.status.code(),
        Some(0),
        "smoke test com status failed deve falhar fechado"
    );

    let _ = fs::remove_dir_all(&dir);
}
