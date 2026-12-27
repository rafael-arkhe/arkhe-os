//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e Integração E2E
//! para a Fase F6 — Bloco `P3` (*Language & Developer Toolchain*):
//! `LAB-07`, `LAB-14`, `LAB-15`, `LAB-18` e `LAB-20`.

use std::collections::{BTreeMap, BTreeSet};

use arkhe_usf::canonical::{canonical_struct_digest, parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    CanonicalizationMode, EventEnvelope, ExecutionContract, ExecutionScope, FhsAccessOp,
    FhsAccessRequest, FhsMountPolicy, LifecycleRecord, LifecycleState, NetworkEgress,
    ResourceBudget, TrustZone, UniversalComponentContract, UsfError, SCHEMA_EVENT_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
};
use arkhe_usf::labs_p3::{
    EditorLimits, InterpreterBudget, InterpreterReceipt, Lab07TypedInterpreter,
    Lab14PackageManager, Lab15RestrictedShell, Lab18TextEditor, Lab20ContentVcs, LangBinOp,
    LangExpr, LangFunction, LangProgram, LangType, LangValue, LockfileEntry, PackageLockfile,
    PackageManifest, PackageSpec, ShellPolicy, VcsCommit,
};
use arkhe_usf::orchestrator::BuildOrchestrator;
use arkhe_usf::store::ArtifactStore;

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        cpu_millicores: 250,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    }
}

fn sample_event(idempotency_key: &str, payload_digest: &str, seq: u64) -> EventEnvelope {
    EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: format!("evt-p3-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-f6-p3".to_string(),
        producer_identity: "usf.p3.runner".to_string(),
        occurred_at_utc: "2026-12-27T12:00:00Z".to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn issue_p3_ec(
    broker: &mut ExecutionBroker,
    policy: &mut PolicyEngine,
    ucc: &UniversalComponentContract,
    fhs_policy: FhsMountPolicy,
    idem_key: &str,
) -> (ExecutionContract, LifecycleRecord) {
    policy.add_rule(PolicyRule {
        identity: "usf-p3-runner".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-p3-runner".to_string(),
            lab_id: ucc.lab_id.clone(),
            trust_zone: TrustZone::Z2,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let mut lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    let ec = broker
        .issue_execution_contract_with_fhs_policy(
            ucc,
            &lc,
            policy,
            &decision,
            TrustZone::Z2,
            idem_key,
            default_budget(),
            fhs_policy,
            5_000,
        )
        .unwrap();
    (ec, lc)
}

fn factorial_program(n: i64) -> LangProgram {
    LangProgram {
        functions: vec![LangFunction {
            name: "fact".to_string(),
            params: vec![("n".to_string(), LangType::Int)],
            return_type: LangType::Int,
            body: LangExpr::If {
                cond: Box::new(LangExpr::BinOp {
                    op: LangBinOp::Le,
                    lhs: Box::new(LangExpr::Var {
                        name: "n".to_string(),
                    }),
                    rhs: Box::new(LangExpr::IntLit { value: 1 }),
                }),
                then_branch: Box::new(LangExpr::IntLit { value: 1 }),
                else_branch: Box::new(LangExpr::BinOp {
                    op: LangBinOp::Mul,
                    lhs: Box::new(LangExpr::Var {
                        name: "n".to_string(),
                    }),
                    rhs: Box::new(LangExpr::Call {
                        fn_name: "fact".to_string(),
                        args: vec![LangExpr::BinOp {
                            op: LangBinOp::Sub,
                            lhs: Box::new(LangExpr::Var {
                                name: "n".to_string(),
                            }),
                            rhs: Box::new(LangExpr::IntLit { value: 1 }),
                        }],
                    }),
                }),
            },
        }],
        main: LangExpr::Call {
            fn_name: "fact".to_string(),
            args: vec![LangExpr::IntLit { value: n }],
        },
    }
}

// ============================================================================
// LAB-07 (Programming Language): positivo + adversariais fail-closed
// ============================================================================
#[test]
fn lab07_typed_interpreter_positive_and_fail_closed_adversarial() {
    let prog = factorial_program(5);
    let mut store = ArtifactStore::new();

    // Positivo: determinismo e recibo + EVC persistidos
    let (r1, ac1, evc1) = Lab07TypedInterpreter::execute_to_store(
        &prog,
        InterpreterBudget::default(),
        &mut store,
        "art-lab07-fact5",
        "2026-12-27T12:00:00Z",
    )
    .unwrap();
    let r2 = Lab07TypedInterpreter::evaluate(&prog, InterpreterBudget::default()).unwrap();
    assert_eq!(r1.result, LangValue::Int(120));
    assert_eq!(r1.result_type, LangType::Int);
    assert_eq!(r1, r2);
    assert_eq!(evc1.subject_artifact_digest, ac1.content_digest);
    let stored = store.get(&ac1.content_digest).unwrap();
    let parsed: InterpreterReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, r1);

    // Adversarial 1: estouro de max_steps -> fail-closed
    assert!(matches!(
        Lab07TypedInterpreter::evaluate(
            &prog,
            InterpreterBudget {
                max_steps: 5,
                max_depth: 64,
            }
        ),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 2: recursão excessiva (max_depth) -> fail-closed
    assert!(matches!(
        Lab07TypedInterpreter::evaluate(
            &factorial_program(20),
            InterpreterBudget {
                max_steps: 10_000,
                max_depth: 8,
            }
        ),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 3: erro de tipo (Int + Bool) -> fail-closed
    let bad_type_binop = LangProgram {
        functions: Vec::new(),
        main: LangExpr::BinOp {
            op: LangBinOp::Add,
            lhs: Box::new(LangExpr::IntLit { value: 1 }),
            rhs: Box::new(LangExpr::BoolLit { value: true }),
        },
    };
    assert!(matches!(
        Lab07TypedInterpreter::evaluate(&bad_type_binop, InterpreterBudget::default()),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 4: erro de tipo em Let (declarado Bool, valor Int) -> fail-closed
    let bad_type_let = LangProgram {
        functions: Vec::new(),
        main: LangExpr::Let {
            name: "x".to_string(),
            declared_type: LangType::Bool,
            value: Box::new(LangExpr::IntLit { value: 42 }),
            body: Box::new(LangExpr::Var {
                name: "x".to_string(),
            }),
        },
    };
    assert!(matches!(
        Lab07TypedInterpreter::evaluate(&bad_type_let, InterpreterBudget::default()),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 5: divisão por zero -> fail-closed
    let div_zero = LangProgram {
        functions: Vec::new(),
        main: LangExpr::BinOp {
            op: LangBinOp::Div,
            lhs: Box::new(LangExpr::IntLit { value: 10 }),
            rhs: Box::new(LangExpr::IntLit { value: 0 }),
        },
    };
    assert!(matches!(
        Lab07TypedInterpreter::evaluate(&div_zero, InterpreterBudget::default()),
        Err(UsfError::ExecutionFailed { .. })
    ));
}

// ============================================================================
// LAB-14 (Package Manager): DAG acíclico + lockfile SHA-256 estrito
// ============================================================================
#[test]
fn lab14_package_manager_dag_lockfile_positive_and_fail_closed() {
    let manifest = PackageManifest {
        root_packages: vec!["app".to_string()],
        packages: vec![
            PackageSpec {
                name: "app".to_string(),
                version: "1.0.0".to_string(),
                dependencies: vec!["core".to_string(), "cli".to_string()],
            },
            PackageSpec {
                name: "cli".to_string(),
                version: "0.2.0".to_string(),
                dependencies: vec!["core".to_string()],
            },
            PackageSpec {
                name: "core".to_string(),
                version: "0.1.0".to_string(),
                dependencies: Vec::new(),
            },
        ],
    };

    let blobs = BTreeMap::from([
        ("core".to_string(), b"core-pkg-bytes-v0.1.0".to_vec()),
        ("cli".to_string(), b"cli-pkg-bytes-v0.2.0".to_vec()),
        ("app".to_string(), b"app-pkg-bytes-v1.0.0".to_vec()),
    ]);
    let lockfile = PackageLockfile {
        entries: BTreeMap::from([
            (
                "core".to_string(),
                LockfileEntry {
                    name: "core".to_string(),
                    version: "0.1.0".to_string(),
                    sha256: sha256_digest(&blobs["core"]),
                },
            ),
            (
                "cli".to_string(),
                LockfileEntry {
                    name: "cli".to_string(),
                    version: "0.2.0".to_string(),
                    sha256: sha256_digest(&blobs["cli"]),
                },
            ),
            (
                "app".to_string(),
                LockfileEntry {
                    name: "app".to_string(),
                    version: "1.0.0".to_string(),
                    sha256: sha256_digest(&blobs["app"]),
                },
            ),
        ]),
    };

    // Positivo: ordem topológica determinística core -> cli -> app
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = Lab14PackageManager::resolve_to_store(
        &manifest,
        &lockfile,
        &blobs,
        &mut store,
        "art-lab14-resolve",
        "2026-12-27T12:00:00Z",
    )
    .unwrap();
    assert_eq!(receipt.install_order, vec!["core", "cli", "app"]);
    assert_eq!(receipt.verified_digests.len(), 3);
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);

    // Adversarial 1: ciclo de dependências -> ERR_BUILD_GRAPH_CYCLE
    let cyclic_manifest = PackageManifest {
        root_packages: vec!["a".to_string()],
        packages: vec![
            PackageSpec {
                name: "a".to_string(),
                version: "1.0.0".to_string(),
                dependencies: vec!["b".to_string()],
            },
            PackageSpec {
                name: "b".to_string(),
                version: "1.0.0".to_string(),
                dependencies: vec!["a".to_string()],
            },
        ],
    };
    assert!(matches!(
        Lab14PackageManager::resolve_and_verify(&cyclic_manifest, &lockfile, &blobs),
        Err(UsfError::BuildGraphCycle { .. })
    ));

    // Adversarial 2: dependência não declarada -> fail-closed
    let undeclared_manifest = PackageManifest {
        root_packages: vec!["app".to_string()],
        packages: vec![PackageSpec {
            name: "app".to_string(),
            version: "1.0.0".to_string(),
            dependencies: vec!["ghost-dep".to_string()],
        }],
    };
    assert!(matches!(
        Lab14PackageManager::resolve_and_verify(&undeclared_manifest, &lockfile, &blobs),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Adversarial 3: digest SHA-256 divergente no blob -> ERR_ARTIFACT_INTEGRITY
    let mut tampered_blobs = blobs.clone();
    tampered_blobs.insert("core".to_string(), b"core-pkg-TAMPERED".to_vec());
    assert!(matches!(
        Lab14PackageManager::resolve_and_verify(&manifest, &lockfile, &tampered_blobs),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 4: entrada ausente no lockfile -> ERR_ARTIFACT_INTEGRITY
    let mut incomplete_lock = lockfile.clone();
    incomplete_lock.entries.remove("cli");
    assert!(matches!(
        Lab14PackageManager::resolve_and_verify(&manifest, &incomplete_lock, &blobs),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
}

// ============================================================================
// LAB-15 (Shell): parser determinístico de pipelines + bloqueio de injeção
// ============================================================================
#[test]
fn lab15_restricted_shell_pipeline_positive_and_fail_closed() {
    let policy = ShellPolicy::default_safe();
    let mut store = ArtifactStore::new();

    // Positivo: pipeline determinístico com comandos na allowlist
    let (receipt, ac, evc) = Lab15RestrictedShell::execute_to_store(
        "echo arkhe usf p3 | upper | trim",
        &policy,
        &mut store,
        "art-lab15-pipe",
        "2026-12-27T12:00:00Z",
    )
    .unwrap();
    assert_eq!(receipt.stdout, "ARKHE USF P3");
    assert_eq!(receipt.stages_executed, 3);
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);

    let count_receipt =
        Lab15RestrictedShell::execute_pipeline("echo um dois tres | wc", &policy).unwrap();
    assert_eq!(count_receipt.stdout, "3");

    // Adversarial 1: comando fora da allowlist -> ERR_POLICY_DENIED
    for forbidden_cmd in ["rm -rf /", "sh -c id", "cat /etc/passwd", "echo ok | sh"] {
        assert!(
            matches!(
                Lab15RestrictedShell::execute_pipeline(forbidden_cmd, &policy),
                Err(UsfError::PolicyDenied { .. })
            ),
            "comando não permitido '{forbidden_cmd}' deveria ser bloqueado fail-closed"
        );
    }

    // Adversarial 2: injeção de metacaracteres (;, &&, ||, `, $(...), redirecionamentos, NUL)
    for injection in [
        "echo hi; echo pwned",
        "echo hi && echo pwned",
        "echo hi || echo pwned",
        "echo `id`",
        "echo $(whoami)",
        "echo ${PATH}",
        "echo secret > /tmp/out",
        "echo secret >> /tmp/out",
        "grep root < /etc/passwd",
        "echo hi\0bad",
        "echo hi\\nworld",
    ] {
        assert!(
            matches!(
                Lab15RestrictedShell::parse_pipeline(injection, &policy),
                Err(UsfError::PolicyDenied { .. })
            ),
            "injeção '{injection}' deveria ser bloqueada fail-closed"
        );
    }

    // Adversarial 3: estágio vazio em pipeline -> fail-closed
    for malformed in ["| upper", "echo hi |", "echo hi | | upper"] {
        assert!(matches!(
            Lab15RestrictedShell::parse_pipeline(malformed, &policy),
            Err(UsfError::SchemaValidation { .. })
        ));
    }
}

// ============================================================================
// LAB-18 (Text Editor): limites explícitos + commit atômico via FhsMountPolicy
// ============================================================================
#[test]
fn lab18_text_editor_bounds_and_fhs_atomic_commit_fail_closed() {
    let mut broker = ExecutionBroker::new("broker-lab18", "secret-lab18");
    let mut pe = PolicyEngine::new();
    let mut store = ArtifactStore::new();

    let ucc = Lab18TextEditor::ucc(sha256_digest(b"lab18-bin"));
    let (ec, _lc) = issue_p3_ec(
        &mut broker,
        &mut pe,
        &ucc,
        Lab18TextEditor::fhs_mount_policy(),
        "idem-lab18-editor-01",
    );

    let mut editor = Lab18TextEditor::new(EditorLimits {
        max_total_bytes: 32,
        max_lines: 3,
        max_line_bytes: 16,
    })
    .unwrap();

    // Positivo: edições determinísticas dentro dos limites
    editor.insert_line(0, "linha um").unwrap();
    editor.insert_line(1, "linha dois").unwrap();
    editor.replace_line(1, "linha 2").unwrap();
    assert_eq!(editor.render(), "linha um\nlinha 2");

    // Adversarial 1: estouro de max_line_bytes -> fail-closed, buffer inalterado
    assert!(matches!(
        editor.insert_line(2, "0123456789abcdefX"),
        Err(UsfError::ExecutionFailed { .. })
    ));
    assert_eq!(editor.line_count(), 2);

    // Adversarial 2: estouro de max_total_bytes -> fail-closed, buffer inalterado
    assert!(matches!(
        editor.insert_line(2, "1234567890123456"),
        Err(UsfError::ExecutionFailed { .. })
    ));
    assert_eq!(editor.line_count(), 2);

    // Adversarial 3: estouro de max_lines -> fail-closed
    editor.insert_line(2, "l3").unwrap();
    assert!(matches!(
        editor.insert_line(3, "l4"),
        Err(UsfError::ExecutionFailed { .. })
    ));
    assert_eq!(editor.line_count(), 3);

    // Adversarial 4: commit fora de caminhos graváveis autorizados via FhsMountPolicy -> fail-closed
    for denied_path in [
        "/etc/passwd",
        "/boot/vmlinuz",
        "/opt/tool/config",
        "/root/notes.txt",
        "/var/z3/cross-zone.txt",
        "/tmp/../etc/shadow",
    ] {
        let res = editor.atomic_commit_guarded(
            &broker,
            &ec,
            &pe,
            denied_path,
            false,
            &mut store,
            "art-lab18-denied",
            "2026-12-27T12:00:00Z",
        );
        assert!(
            matches!(res, Err(UsfError::FhsMountDenied { .. })),
            "commit em '{denied_path}' deveria ser bloqueado por FhsMountPolicy"
        );
        assert!(editor.read_committed(denied_path).is_none());
    }

    // Adversarial 5: commit em /home como root -> fail-closed (RW_NON_ROOT)
    assert!(matches!(
        editor.atomic_commit_guarded(
            &broker,
            &ec,
            &pe,
            "/home/dev/doc.txt",
            true,
            &mut store,
            "art-lab18-root-home",
            "2026-12-27T12:00:00Z",
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // Positivo: commit atômico em caminho gravável autorizado (/var/z2/...) -> aceito
    let (receipt, ac, evc) = editor
        .atomic_commit_guarded(
            &broker,
            &ec,
            &pe,
            "/var/z2/editor/doc.txt",
            false,
            &mut store,
            "art-lab18-ok",
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    assert_eq!(receipt.line_count, 3);
    assert_eq!(receipt.commit_version, 1);
    assert_eq!(
        editor.read_committed("/var/z2/editor/doc.txt"),
        Some("linha um\nlinha 2\nl3")
    );
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);
}

// ============================================================================
// LAB-20 (Version Control System): SHA-256 imutável + integridade do grafo
// ============================================================================
#[test]
fn lab20_content_vcs_graph_integrity_positive_and_fail_closed() {
    let mut vcs = Lab20ContentVcs::new();
    let mut store = ArtifactStore::new();

    let b1 = vcs.put_blob("fn main() { println!(\"v1\"); }").unwrap();
    let b2 = vcs.put_blob("fn main() { println!(\"v2\"); }").unwrap();

    let c1 = vcs
        .commit(
            BTreeMap::from([("src/main.rs".to_string(), b1.clone())]),
            Vec::new(),
            "dev@arkhe",
            "commit inicial",
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    let c2 = vcs
        .commit(
            BTreeMap::from([("src/main.rs".to_string(), b2)]),
            vec![c1.commit_digest.clone()],
            "dev@arkhe",
            "atualiza main",
            "2026-12-27T12:01:00Z",
        )
        .unwrap();

    // Positivo: grafo íntegro + snapshot persistido no ArtifactStore
    let (receipt, ac, evc) = vcs
        .snapshot_to_store(
            &c2.commit_digest,
            &mut store,
            "art-lab20-snap",
            "2026-12-27T12:02:00Z",
        )
        .unwrap();
    assert_eq!(receipt.commit_count, 2);
    assert_eq!(receipt.blob_count, 2);
    assert_eq!(receipt.head_commit, c2.commit_digest);
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);

    // Adversarial 1: parent ausente -> ERR_ARTIFACT_INTEGRITY
    let missing_parent = sha256_digest(b"non-existent-parent");
    assert!(matches!(
        vcs.commit(
            BTreeMap::from([("src/main.rs".to_string(), b1.clone())]),
            vec![missing_parent],
            "dev@arkhe",
            "orphan",
            "2026-12-27T12:03:00Z",
        ),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 2: commit com digest adulterado via ingest_commit -> ERR_ARTIFACT_INTEGRITY
    let mut forged_commit = c2.clone();
    forged_commit.message = "mensagem adulterada".to_string();
    assert!(matches!(
        vcs.ingest_commit(forged_commit),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 3: blob adulterado detectado em verify_graph_integrity -> ERR_ARTIFACT_INTEGRITY
    let mut vcs_tampered = vcs.clone();
    assert!(vcs_tampered.tamper_blob_for_test(&b1, "CONTEUDO ADULTERADO"));
    assert!(matches!(
        vcs_tampered.verify_graph_integrity(),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 4: ciclo no grafo de commits detectado fail-closed -> ERR_BUILD_GRAPH_CYCLE
    let mut vcs_cyclic = Lab20ContentVcs::new();
    let cb = vcs_cyclic.put_blob("cycle").unwrap();
    let d_a = sha256_digest(b"commit-a");
    let d_b = sha256_digest(b"commit-b");
    vcs_cyclic.inject_raw_commit_for_test(VcsCommit {
        tree: BTreeMap::from([("a.txt".to_string(), cb.clone())]),
        parents: vec![d_b.clone()],
        author: "dev".to_string(),
        message: "a".to_string(),
        timestamp_utc: "2026-12-27T12:00:00Z".to_string(),
        commit_digest: d_a.clone(),
    });
    vcs_cyclic.inject_raw_commit_for_test(VcsCommit {
        tree: BTreeMap::from([("b.txt".to_string(), cb)]),
        parents: vec![d_a],
        author: "dev".to_string(),
        message: "b".to_string(),
        timestamp_utc: "2026-12-27T12:00:01Z".to_string(),
        commit_digest: d_b,
    });
    assert!(matches!(
        vcs_cyclic.verify_graph_integrity(),
        Err(UsfError::BuildGraphCycle { .. })
    ));
}

// ============================================================================
// Integração Ponta a Ponta (E2E): Todos os 5 Labs P3 via BuildOrchestrator,
// PolicyEngine, ExecutionBroker, FhsMountPolicy e ArtifactStore
// ============================================================================
#[test]
fn e2e_f6_p3_five_labs_orchestrated_via_execution_broker() {
    let mut store = ArtifactStore::new();
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker-f6-p3-e2e", "secret-f6-p3-e2e");

    // 1. Registrar artefatos binários dos 5 labs P3 no ArtifactStore
    let bin_07 = store
        .store_payload(
            "bin-lab07",
            b"usf-lab07-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab07TypedInterpreter::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    let bin_14 = store
        .store_payload(
            "bin-lab14",
            b"usf-lab14-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab14PackageManager::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    let bin_15 = store
        .store_payload(
            "bin-lab15",
            b"usf-lab15-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab15RestrictedShell::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    let bin_18 = store
        .store_payload(
            "bin-lab18",
            b"usf-lab18-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab18TextEditor::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    let bin_20 = store
        .store_payload(
            "bin-lab20",
            b"usf-lab20-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab20ContentVcs::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();

    let ucc_07 = Lab07TypedInterpreter::ucc(bin_07.content_digest);
    let ucc_14 = Lab14PackageManager::ucc(bin_14.content_digest);
    let ucc_15 = Lab15RestrictedShell::ucc(bin_15.content_digest);
    let ucc_18 = Lab18TextEditor::ucc(bin_18.content_digest);
    let ucc_20 = Lab20ContentVcs::ucc(bin_20.content_digest);

    let manifests = vec![
        Lab07TypedInterpreter::manifest(canonical_struct_digest(&ucc_07).unwrap()),
        Lab14PackageManager::manifest(canonical_struct_digest(&ucc_14).unwrap()),
        Lab15RestrictedShell::manifest(canonical_struct_digest(&ucc_15).unwrap()),
        Lab18TextEditor::manifest(canonical_struct_digest(&ucc_18).unwrap()),
        Lab20ContentVcs::manifest(canonical_struct_digest(&ucc_20).unwrap()),
    ];
    let components = vec![
        ucc_07.clone(),
        ucc_14.clone(),
        ucc_15.clone(),
        ucc_18.clone(),
        ucc_20.clone(),
    ];

    // 2. Validar todos os manifestos e UCCs no BuildOrchestrator
    let plan = BuildOrchestrator::new()
        .plan_build(&manifests, &components, &[], &BTreeMap::new(), &[])
        .unwrap();
    assert_eq!(
        plan.build_order,
        vec!["LAB-07", "LAB-14", "LAB-15", "LAB-18", "LAB-20"]
    );

    // 3. Emitir ECs autenticados e executar cada um dos 5 labs sob o ExecutionBroker
    let (ec_07, lc_07) = issue_p3_ec(
        &mut broker,
        &mut policy,
        &ucc_07,
        Lab07TypedInterpreter::fhs_mount_policy(),
        "idem-f6-e2e-lab07-01",
    );
    let out_07 = invoke_component_guarded(
        &mut broker,
        Some(&ec_07),
        &lc_07,
        &sample_event("idem-f6-e2e-lab07-01", &sha256_digest(b"fact-4"), 1),
        || {
            let (rec, ac, evc) = Lab07TypedInterpreter::execute_to_store(
                &factorial_program(4),
                InterpreterBudget::default(),
                &mut store,
                "art-e2e-lab07",
                "2026-12-27T12:00:01Z",
            )?;
            assert_eq!(rec.result, LangValue::Int(24));
            assert_eq!(evc.subject_artifact_digest, ac.content_digest);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_07.output_bytes).unwrap())
        .is_ok());

    let (ec_14, lc_14) = issue_p3_ec(
        &mut broker,
        &mut policy,
        &ucc_14,
        Lab14PackageManager::fhs_mount_policy(),
        "idem-f6-e2e-lab14-01",
    );
    let out_14 = invoke_component_guarded(
        &mut broker,
        Some(&ec_14),
        &lc_14,
        &sample_event("idem-f6-e2e-lab14-01", &sha256_digest(b"pkg-e2e"), 1),
        || {
            let m = PackageManifest {
                root_packages: vec!["tool".to_string()],
                packages: vec![PackageSpec {
                    name: "tool".to_string(),
                    version: "0.1.0".to_string(),
                    dependencies: Vec::new(),
                }],
            };
            let blobs = BTreeMap::from([("tool".to_string(), b"tool-v0.1.0".to_vec())]);
            let lock = PackageLockfile {
                entries: BTreeMap::from([(
                    "tool".to_string(),
                    LockfileEntry {
                        name: "tool".to_string(),
                        version: "0.1.0".to_string(),
                        sha256: sha256_digest(&blobs["tool"]),
                    },
                )]),
            };
            let (_rec, ac, _evc) = Lab14PackageManager::resolve_to_store(
                &m,
                &lock,
                &blobs,
                &mut store,
                "art-e2e-lab14",
                "2026-12-27T12:00:02Z",
            )?;
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_14.output_bytes).unwrap())
        .is_ok());

    let (ec_15, lc_15) = issue_p3_ec(
        &mut broker,
        &mut policy,
        &ucc_15,
        Lab15RestrictedShell::fhs_mount_policy(),
        "idem-f6-e2e-lab15-01",
    );
    let out_15 = broker
        .execute_with_fhs_checks(
            &ec_15,
            &lc_15,
            &sample_event("idem-f6-e2e-lab15-01", &sha256_digest(b"shell-e2e"), 1),
            &policy,
            &[FhsAccessRequest {
                path: "/var/z2/shell/audit.log".to_string(),
                operation: FhsAccessOp::Write,
                actor_is_root: false,
                caller_zone: TrustZone::Z2,
                artifact_digest: None,
            }],
            None,
            || {
                let (rec, ac, _evc) = Lab15RestrictedShell::execute_to_store(
                    "echo arkhe | upper",
                    &ShellPolicy::default_safe(),
                    &mut store,
                    "art-e2e-lab15",
                    "2026-12-27T12:00:03Z",
                )?;
                assert_eq!(rec.stdout, "ARKHE");
                Ok(ac.content_digest.into_bytes())
            },
        )
        .unwrap();
    assert!(store
        .get(&String::from_utf8(out_15.output_bytes).unwrap())
        .is_ok());

    let (ec_18, _lc_18) = issue_p3_ec(
        &mut broker,
        &mut policy,
        &ucc_18,
        Lab18TextEditor::fhs_mount_policy(),
        "idem-f6-e2e-lab18-01",
    );
    let mut editor = Lab18TextEditor::new(EditorLimits::default()).unwrap();
    editor
        .insert_line(0, "pub const USF: &str = \"P3\";")
        .unwrap();
    let (_ed_rec, ed_ac, _ed_evc) = editor
        .atomic_commit_guarded(
            &broker,
            &ec_18,
            &policy,
            "/home/dev/usf_p3.rs",
            false,
            &mut store,
            "art-e2e-lab18",
            "2026-12-27T12:00:04Z",
        )
        .unwrap();
    assert!(store.get(&ed_ac.content_digest).is_ok());

    let (ec_20, lc_20) = issue_p3_ec(
        &mut broker,
        &mut policy,
        &ucc_20,
        Lab20ContentVcs::fhs_mount_policy(),
        "idem-f6-e2e-lab20-01",
    );
    let committed_source = editor
        .read_committed("/home/dev/usf_p3.rs")
        .unwrap()
        .to_string();
    let out_20 = invoke_component_guarded(
        &mut broker,
        Some(&ec_20),
        &lc_20,
        &sample_event(
            "idem-f6-e2e-lab20-01",
            &sha256_digest(committed_source.as_bytes()),
            1,
        ),
        || {
            let mut vcs = Lab20ContentVcs::new();
            let blob = vcs.put_blob(&committed_source)?;
            let commit = vcs.commit(
                BTreeMap::from([("src/usf_p3.rs".to_string(), blob)]),
                Vec::new(),
                "usf-p3-runner",
                "commit inicial P3",
                "2026-12-27T12:00:05Z",
            )?;
            let (_vcs_rec, ac, _evc) = vcs.snapshot_to_store(
                &commit.commit_digest,
                &mut store,
                "art-e2e-lab20",
                "2026-12-27T12:00:05Z",
            )?;
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_20.output_bytes).unwrap())
        .is_ok());

    // Confirma que os 5 labs P3 têm nomes e escopos distintos
    let lab_ids: BTreeSet<&str> = manifests.iter().map(|m| m.lab_id.as_str()).collect();
    assert_eq!(lab_ids.len(), 5);
}
