//! Suíte de conformidade normativa `USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2`
//! (`USF-EXEC-002` & `USF-FND-003` integrados ao `FilesystemPolicyMountManager` e `LAB-12`).
//!
//! Cobre os 14 testes obrigatórios com evidências estruturadas `FsConformanceEvidence`
//! (14/14 `PASS`):
//! - `FS-CONF-001`..`004`: isolamento entre projetos, bloqueio de escape/projeção fora de escopo,
//!   revogação de projeção/mount, rejeição *fail-closed* de `ExecutionIsolationProfile` não confirmado.
//! - `FS-ART-001`..`003`: publicação atômica + SHA-256, proibição de sobrescrita/colisão divergente,
//!   bloqueio de promoção direta de `UNKNOWN` sem reconciliação.
//! - `FS-EVD-001`..`002`: integridade append-only/WORM e imunidade de `EFFECT_UNKNOWN_QUARANTINED` ao GC.
//! - `FS-TMP-001`..`002`: limpeza segura de `/usf/tmp/` por `execution_id` + `lease` expirado e
//!   proteção de temporários ativos/de outra execução (nunca apenas PID).
//! - `FS-REC-001`: reconciliação `fs.recovery.reconcile` pós-perda de resposta do backend sem apagar incertezas.
//! - `FS-AUTH-001`: desconexão de `PolicyEngine`, bypass direto do backend e replay de `nonce`.
//! - `FS-STATE-001`: máquina de estados de escrita monotônica e validação fechada de `EvidenceVerdict` / `FsConformanceEvidence`.

use arkhe_usf::canonical::{parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    ArtifactPublicationState, EvidenceVerdict, ExecutionIsolationProfile, FhsCompatibilityState,
    FhsMountPolicy, FilesystemObjectDescriptor, FilesystemPolicyDecision, FsAccessMode,
    FsConformanceEvidence, FsDecisionVerdict, FsDurabilityClass, FsIntegrityAlgorithm,
    FsObjectState, FsOperation, FsStorageClass, IsolationEnforcementResult, TemporaryObjectState,
    TrustZone, UsfError, WriteLifecycleState, FHS_COMPLEMENTARY_PATHS,
    SCHEMA_EXECUTION_ISOLATION_PROFILE_V1, SCHEMA_FS_OBJECT_DESCRIPTOR_V1,
};
use arkhe_usf::fs_hierarchy::{FilesystemPolicyMountManager, FsAccessContext};
use arkhe_usf::governance::{ExecutionBroker, PolicyEngine};

const NOW_UTC: &str = "2026-12-27T12:00:00Z";
const EXPIRES_UTC: &str = "2026-12-27T13:00:00Z";

fn build_isolation_profile(
    execution_id: &str,
    profile_id: &str,
    enforcement_result: IsolationEnforcementResult,
) -> ExecutionIsolationProfile {
    let mut profile = ExecutionIsolationProfile {
        schema_version: SCHEMA_EXECUTION_ISOLATION_PROFILE_V1.to_string(),
        execution_id: execution_id.to_string(),
        isolation_profile_id: profile_id.to_string(),
        isolation_profile_digest: String::new(),
        executor_identity: "usf.lab13.device-sandbox".to_string(),
        kernel_identity: "linux-6.12-hardened-usf".to_string(),
        namespace_configuration_digest: sha256_digest(b"ns-mnt-pid-net-uts-ipc"),
        capabilities_digest: sha256_digest(b"caps-drop-all"),
        seccomp_profile_digest: sha256_digest(b"seccomp-strict-v1"),
        lsm_policy_digest: sha256_digest(b"landlock-apparmor-v1"),
        mount_configuration_digest: sha256_digest(b"mount-ro-strict-v1"),
        device_policy_digest: sha256_digest(b"dev-allowlist-minimal-v1"),
        enforcement_result,
    };
    profile.isolation_profile_digest = profile.compute_digest().expect("digest canônico válido");
    profile
}

#[allow(clippy::too_many_arguments)]
fn issue_decision(
    policy_engine: &mut PolicyEngine,
    principal_id: &str,
    project_id: &str,
    execution_id: &str,
    object_id: &str,
    operation: FsOperation,
    access_mode: FsAccessMode,
    resource_scope: &str,
    profile_id: &str,
    nonce: &str,
) -> FilesystemPolicyDecision {
    policy_engine
        .issue_fs_policy_decision(
            "pol.usf.fs.v02",
            "0.2.0",
            principal_id,
            project_id,
            execution_id,
            object_id,
            operation,
            access_mode,
            resource_scope,
            TrustZone::Z2,
            profile_id,
            FsDecisionVerdict::Allow,
            EXPIRES_UTC,
            nonce,
        )
        .expect("PolicyEngine conectado deve emitir decisão válida")
}

fn make_ctx(
    principal_id: &str,
    project_id: &str,
    execution_id: &str,
    object_id: &str,
    operation: FsOperation,
    access_mode: FsAccessMode,
    resource_scope: &str,
) -> FsAccessContext {
    FsAccessContext {
        principal_id: principal_id.to_string(),
        project_id: project_id.to_string(),
        execution_id: execution_id.to_string(),
        object_id: object_id.to_string(),
        operation,
        access_mode,
        resource_scope: resource_scope.to_string(),
        now_utc: NOW_UTC.to_string(),
    }
}

fn assert_pass_evidence(ev: &FsConformanceEvidence, expected_test_id: &str) {
    ev.validate()
        .expect("FsConformanceEvidence deve ser válida");
    assert_eq!(ev.test_id, expected_test_id);
    assert_eq!(ev.verdict, EvidenceVerdict::Pass);
    assert!(ev.no_auto_generalization);
}

// ============================================================================
// FS-CONF-001: Isolamento entre projetos (FS-I04)
// ============================================================================
fn run_fs_conf_001() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof_a = build_isolation_profile("exec-a", "iso-a", IsolationEnforcementResult::Confirmed);
    let prof_b = build_isolation_profile("exec-b", "iso-b", IsolationEnforcementResult::Confirmed);

    // Publica artefato no projeto A
    let pub_ctx = make_ctx(
        "principal-a",
        "proj-alpha",
        "exec-a",
        "art-secret-a",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-alpha/artifacts/art-secret-a",
    );
    let pub_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-alpha",
        "exec-a",
        "art-secret-a",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-alpha/artifacts/art-secret-a",
        "iso-a",
        "nonce-conf-001-a",
    );
    manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof_a,
            &pub_dec,
            &pub_ctx,
            "idem-conf-001-alpha-01",
            b"dados-confidenciais-alpha",
        )
        .expect("publicação no projeto A deve suceder");

    // Projeto B tenta ler artefato do projeto A -> bloqueado fail-closed (FS-I04)
    let cross_ctx = make_ctx(
        "principal-b",
        "proj-beta",
        "exec-b",
        "art-secret-a",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-beta/artifacts/art-secret-a",
    );
    let cross_dec = issue_decision(
        &mut policy,
        "principal-b",
        "proj-beta",
        "exec-b",
        "art-secret-a",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-beta/artifacts/art-secret-a",
        "iso-b",
        "nonce-conf-001-b",
    );
    let err = manager
        .read_artifact(&policy, &broker, &prof_b, &cross_dec, &cross_ctx)
        .expect_err("leitura cross-project deve falhar fail-closed");
    assert!(matches!(err, UsfError::PolicyDenied { .. }));

    // Projeto A lê seu próprio artefato com sucesso
    let own_ctx = make_ctx(
        "principal-a",
        "proj-alpha",
        "exec-a",
        "art-secret-a",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-alpha/artifacts/art-secret-a",
    );
    let own_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-alpha",
        "exec-a",
        "art-secret-a",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-alpha/artifacts/art-secret-a",
        "iso-a",
        "nonce-conf-001-c",
    );
    let read_bytes = manager
        .read_artifact(&policy, &broker, &prof_a, &own_dec, &own_ctx)
        .expect("projeto A deve ler seu próprio artefato");
    assert_eq!(read_bytes, b"dados-confidenciais-alpha");

    FsConformanceEvidence::build(
        "ev-fs-conf-001",
        "FS-CONF-001",
        vec!["FS-I04".to_string()],
        "art-secret-a",
        "exec-b",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "isolamento entre projetos confirmado: leitura cross-project bloqueada fail-closed",
    )
    .unwrap()
}

#[test]
fn fs_conf_001_project_isolation() {
    let ev = run_fs_conf_001();
    assert_pass_evidence(&ev, "FS-CONF-001");
}

// ============================================================================
// FS-CONF-002: Bloqueio de escape e projeção fora de escopo (FS-I04)
// ============================================================================
fn run_fs_conf_002() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof =
        build_isolation_profile("exec-esc", "iso-esc", IsolationEnforcementResult::Confirmed);

    // Tentativa de traversal `..` fora do escopo do projeto -> bloqueado fail-closed
    let escape_scope = "/usf/projects/proj-a/../proj-b/secret";
    let escape_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-esc",
        "obj-esc",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        escape_scope,
    );
    let escape_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-esc",
        "obj-esc",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        escape_scope,
        "iso-esc",
        "nonce-conf-002-esc",
    );
    assert!(matches!(
        manager.read_artifact(&policy, &broker, &prof, &escape_dec, &escape_ctx),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Publica artefato no projeto A e tenta projetá-lo fora de escopo no projeto B
    let pub_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-esc",
        "art-a",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-a",
    );
    let pub_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-esc",
        "art-a",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-a",
        "iso-esc",
        "nonce-conf-002-pub",
    );
    manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &pub_dec,
            &pub_ctx,
            "idem-conf-002-0001",
            b"conteudo-a",
        )
        .unwrap();

    let proj_out_ctx = make_ctx(
        "principal-b",
        "proj-b",
        "exec-esc",
        "art-a",
        FsOperation::ObjectProject,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-b/mounts/art-a",
    );
    let proj_out_dec = issue_decision(
        &mut policy,
        "principal-b",
        "proj-b",
        "exec-esc",
        "art-a",
        FsOperation::ObjectProject,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-b/mounts/art-a",
        "iso-esc",
        "nonce-conf-002-proj",
    );
    assert!(matches!(
        manager.create_mount(&policy, &broker, &prof, &proj_out_dec, &proj_out_ctx),
        Err(UsfError::PolicyDenied { .. })
    ));

    FsConformanceEvidence::build(
        "ev-fs-conf-002",
        "FS-CONF-002",
        vec!["FS-I04".to_string()],
        "art-a",
        "exec-esc",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "traversal '..' e projeção read-only fora de escopo rejeitados fail-closed",
    )
    .unwrap()
}

#[test]
fn fs_conf_002_out_of_scope_escape_and_projection_blocked() {
    let ev = run_fs_conf_002();
    assert_pass_evidence(&ev, "FS-CONF-002");
}

// ============================================================================
// FS-CONF-003: Revogação imediata de projeção/mount via PolicyRevocationNotice
// ============================================================================
fn run_fs_conf_003() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof =
        build_isolation_profile("exec-mnt", "iso-mnt", IsolationEnforcementResult::Confirmed);

    // Publica artefato
    let pub_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-proj-01",
    );
    let pub_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-proj-01",
        "iso-mnt",
        "nonce-conf-003-pub",
    );
    manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &pub_dec,
            &pub_ctx,
            "idem-conf-003-0001",
            b"artefato-projetado-ro",
        )
        .unwrap();

    // Cria projeção read-only
    let mnt_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::MountCreate,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-a/mounts/art-proj-01",
    );
    let mnt_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::MountCreate,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-a/mounts/art-proj-01",
        "iso-mnt",
        "nonce-conf-003-mnt",
    );
    let mount = manager
        .create_mount(&policy, &broker, &prof, &mnt_dec, &mnt_ctx)
        .expect("montagem RO deve ser criada");

    // Escrita em projeção read-only é proibida
    assert!(matches!(
        manager.write_via_mount(&mount.mount_id, b"mutacao"),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Leitura antes da revogação funciona
    let rd1_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::ObjectRead,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-a/mounts/art-proj-01",
    );
    let rd1_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::ObjectRead,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-a/mounts/art-proj-01",
        "iso-mnt",
        "nonce-conf-003-rd1",
    );
    let data = manager
        .read_via_mount(&mount.mount_id, &policy, &broker, &prof, &rd1_dec, &rd1_ctx)
        .expect("leitura pela projeção ativa deve suceder");
    assert_eq!(data, b"artefato-projetado-ro");

    // Revoga via PolicyRevocationNotice -> fs.mount.revoke
    let notice = policy
        .issue_fs_revocation_notice(
            Some(mnt_dec.policy_decision_id.clone()),
            "exec-mnt",
            "proj-a",
            "revogação imediata de projeção",
            NOW_UTC,
        )
        .unwrap();
    let rev_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::MountRevoke,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-a/mounts/art-proj-01",
    );
    let rev_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::MountRevoke,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-a/mounts/art-proj-01",
        "iso-mnt",
        "nonce-conf-003-rev",
    );
    manager
        .revoke_mount(
            &mount.mount_id,
            &policy,
            &broker,
            &prof,
            &rev_dec,
            &rev_ctx,
            &notice,
        )
        .expect("revogação deve suceder");

    // Acesso subsequente falha fail-closed
    let rd2_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-mnt",
        "art-proj-01",
        FsOperation::ObjectRead,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-a/mounts/art-proj-01",
        "iso-mnt",
        "nonce-conf-003-rd2",
    );
    assert!(matches!(
        manager.read_via_mount(&mount.mount_id, &policy, &broker, &prof, &rd2_dec, &rd1_ctx),
        Err(UsfError::PolicyDenied { .. })
    ));

    FsConformanceEvidence::build(
        "ev-fs-conf-003",
        "FS-CONF-003",
        vec!["FS-I01".to_string(), "FS-I04".to_string()],
        "art-proj-01",
        "exec-mnt",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "projeção RO revogada imediatamente via PolicyRevocationNotice; acessos subsequentes bloqueados",
    )
    .unwrap()
}

#[test]
fn fs_conf_003_mount_and_projection_revocation() {
    let ev = run_fs_conf_003();
    assert_pass_evidence(&ev, "FS-CONF-003");
}

// ============================================================================
// FS-CONF-004: Rejeição fail-closed de ExecutionIsolationProfile não confirmado
// ============================================================================
fn run_fs_conf_004() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    for (idx, result) in [
        IsolationEnforcementResult::Unsupported,
        IsolationEnforcementResult::Rejected,
    ]
    .into_iter()
    .enumerate()
    {
        let prof = build_isolation_profile("exec-iso", "iso-bad", result);
        assert!(matches!(
            broker.validate_isolation_profile(&prof),
            Err(UsfError::PolicyDenied { .. })
        ));

        let ctx = make_ctx(
            "principal-a",
            "proj-a",
            "exec-iso",
            "art-iso",
            FsOperation::ObjectPublish,
            FsAccessMode::NativeObjectAccess,
            "/usf/projects/proj-a/artifacts/art-iso",
        );
        let dec = issue_decision(
            &mut policy,
            "principal-a",
            "proj-a",
            "exec-iso",
            "art-iso",
            FsOperation::ObjectPublish,
            FsAccessMode::NativeObjectAccess,
            "/usf/projects/proj-a/artifacts/art-iso",
            "iso-bad",
            &format!("nonce-conf-004-{idx}"),
        );
        let err = manager
            .publish_artifact_atomic(
                &policy,
                &broker,
                &prof,
                &dec,
                &ctx,
                "idem-conf-004-0001",
                b"payload",
            )
            .expect_err("perfil não confirmado deve ser rejeitado fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    FsConformanceEvidence::build(
        "ev-fs-conf-004",
        "FS-CONF-004",
        vec!["FS-I09".to_string()],
        "art-iso",
        "exec-iso",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "perfis de isolamento UNSUPPORTED e REJECTED bloqueados fail-closed sem equivalência presumida",
    )
    .unwrap()
}

#[test]
fn fs_conf_004_unconfirmed_isolation_profile_rejected_fail_closed() {
    let ev = run_fs_conf_004();
    assert_pass_evidence(&ev, "FS-CONF-004");
}

// ============================================================================
// FS-ART-001: Publicação atômica em 2 fases + identidade por SHA-256
// ============================================================================
fn run_fs_art_001() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof = build_isolation_profile(
        "exec-art1",
        "iso-art1",
        IsolationEnforcementResult::Confirmed,
    );
    let payload = b"artefato-canonico-v1";
    let expected_digest = sha256_digest(payload);

    let ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-art1",
        "art-atomic-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-atomic-01",
    );
    let dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-art1",
        "art-atomic-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-atomic-01",
        "iso-art1",
        "nonce-art-001",
    );
    let art = manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &dec,
            &ctx,
            "idem-art-001-00001",
            payload,
        )
        .expect("publicação atômica deve suceder");

    assert_eq!(art.publication_state, ArtifactPublicationState::Published);
    assert_eq!(art.content_digest, expected_digest);
    assert_eq!(
        art.descriptor.integrity_algorithm,
        FsIntegrityAlgorithm::Sha256
    );
    assert_eq!(
        art.descriptor.content_digest.as_deref(),
        Some(expected_digest.as_str())
    );

    let journal = manager
        .get_write_journal("idem-art-001-00001", "art-atomic-01")
        .expect("diário de escrita presente");
    assert_eq!(
        journal.history,
        vec![
            WriteLifecycleState::IntentDurable,
            WriteLifecycleState::EffectStarted,
            WriteLifecycleState::EffectConfirmed,
            WriteLifecycleState::ResultDurable,
        ]
    );
    manager.backend().verify_wal_integrity().unwrap();

    FsConformanceEvidence::build(
        "ev-fs-art-001",
        "FS-ART-001",
        vec!["FS-I05".to_string(), "FS-I06".to_string()],
        "art-atomic-01",
        "exec-art1",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "publicação atômica em 2 fases concluída com identidade SHA-256 íntegra no WAL LAB-12",
    )
    .unwrap()
}

#[test]
fn fs_art_001_atomic_publication_and_sha256_identity() {
    let ev = run_fs_art_001();
    assert_pass_evidence(&ev, "FS-ART-001");
}

// ============================================================================
// FS-ART-002: Proibição de sobrescrita e colisão divergente (FS-I05 / FS-I16)
// ============================================================================
fn run_fs_art_002() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof = build_isolation_profile(
        "exec-art2",
        "iso-art2",
        IsolationEnforcementResult::Confirmed,
    );
    let ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-art2",
        "art-immut-02",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-immut-02",
    );
    let dec1 = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-art2",
        "art-immut-02",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-immut-02",
        "iso-art2",
        "nonce-art-002-1",
    );
    manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &dec1,
            &ctx,
            "idem-art-002-00001",
            b"versao-original",
        )
        .unwrap();

    // Tentativa de sobrescrita com payload divergente -> ERR_ARTIFACT_INTEGRITY
    let dec2 = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-art2",
        "art-immut-02",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-immut-02",
        "iso-art2",
        "nonce-art-002-2",
    );
    let err = manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &dec2,
            &ctx,
            "idem-art-002-00002",
            b"versao-colisao-divergente",
        )
        .expect_err("sobrescrita divergente deve falhar");
    assert!(matches!(err, UsfError::ArtifactIntegrity { .. }));

    // Tentativa de fs.object.write sobre artefato imutável -> PolicyDenied
    let wr_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-art2",
        "art-immut-02",
        FsOperation::ObjectWrite,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-immut-02",
    );
    let wr_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-art2",
        "art-immut-02",
        FsOperation::ObjectWrite,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-immut-02",
        "iso-art2",
        "nonce-art-002-3",
    );
    assert!(matches!(
        manager.mutate_or_delete_object(&policy, &broker, &prof, &wr_dec, &wr_ctx),
        Err(UsfError::PolicyDenied { .. })
    ));

    FsConformanceEvidence::build(
        "ev-fs-art-002",
        "FS-ART-002",
        vec!["FS-I05".to_string(), "FS-I16".to_string()],
        "art-immut-02",
        "exec-art2",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "sobrescrita e colisão divergente bloqueadas em modo fail-closed",
    )
    .unwrap()
}

#[test]
fn fs_art_002_overwrite_and_divergent_collision_forbidden() {
    let ev = run_fs_art_002();
    assert_pass_evidence(&ev, "FS-ART-002");
}

// ============================================================================
// FS-ART-003: UNKNOWN nunca promovido a PUBLISHED sem reconciliação
// ============================================================================
fn run_fs_art_003() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof = build_isolation_profile(
        "exec-art3",
        "iso-art3",
        IsolationEnforcementResult::Confirmed,
    );
    let ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-art3",
        "art-unknown-03",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-unknown-03",
    );
    let dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-art3",
        "art-unknown-03",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-unknown-03",
        "iso-art3",
        "nonce-art-003",
    );
    let art = manager
        .publish_artifact_simulated_uncertain_outcome(
            &policy,
            &broker,
            &prof,
            &dec,
            &ctx,
            "idem-art-003-00001",
            b"payload-incerto",
            false,
        )
        .unwrap();
    assert_eq!(art.publication_state, ArtifactPublicationState::Unknown);

    // Promoção direta de UNKNOWN -> PUBLISHED deve falhar fail-closed
    assert!(matches!(
        manager.attempt_direct_promote_artifact("art-unknown-03"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert_eq!(
        manager
            .get_artifact("art-unknown-03")
            .unwrap()
            .publication_state,
        ArtifactPublicationState::Unknown
    );

    FsConformanceEvidence::build(
        "ev-fs-art-003",
        "FS-ART-003",
        vec!["FS-I06".to_string(), "FS-I11".to_string()],
        "art-unknown-03",
        "exec-art3",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "promoção direta de ArtifactPublicationState::UNKNOWN para PUBLISHED bloqueada fail-closed",
    )
    .unwrap()
}

#[test]
fn fs_art_003_unknown_never_promoted_without_reconciliation() {
    let ev = run_fs_art_003();
    assert_pass_evidence(&ev, "FS-ART-003");
}

// ============================================================================
// FS-EVD-001: Integridade append-only/WORM bloqueia alteração e exclusão comum
// ============================================================================
fn run_fs_evd_001() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof = build_isolation_profile(
        "exec-evd1",
        "iso-evd1",
        IsolationEnforcementResult::Confirmed,
    );
    let app_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-evd1",
        "evd-worm-01",
        FsOperation::EvidenceAppend,
        FsAccessMode::NativeObjectAccess,
        "/usf/evidence/proj-a/evd-worm-01",
    );
    let app_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-evd1",
        "evd-worm-01",
        FsOperation::EvidenceAppend,
        FsAccessMode::NativeObjectAccess,
        "/usf/evidence/proj-a/evd-worm-01",
        "iso-evd1",
        "nonce-evd-001-1",
    );
    let evd = manager
        .append_worm_evidence(
            &policy,
            &broker,
            &prof,
            &app_dec,
            &app_ctx,
            b"evidencia-worm",
        )
        .expect("append de evidência WORM deve suceder");
    assert_eq!(evd.descriptor.storage_class, FsStorageClass::WormProtected);
    assert_eq!(evd.descriptor.object_state, FsObjectState::WormProtected);

    // Sobrescrita via novo append com mesmo object_id -> bloqueada
    let app_dec2 = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-evd1",
        "evd-worm-01",
        FsOperation::EvidenceAppend,
        FsAccessMode::NativeObjectAccess,
        "/usf/evidence/proj-a/evd-worm-01",
        "iso-evd1",
        "nonce-evd-001-2",
    );
    assert!(matches!(
        manager.append_worm_evidence(&policy, &broker, &prof, &app_dec2, &app_ctx, b"adulterada"),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Exclusão comum via fs.object.delete -> bloqueada fail-closed
    let del_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-evd1",
        "evd-worm-01",
        FsOperation::ObjectDelete,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/evd-worm-01",
    );
    let del_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-evd1",
        "evd-worm-01",
        FsOperation::ObjectDelete,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/evd-worm-01",
        "iso-evd1",
        "nonce-evd-001-3",
    );
    assert!(matches!(
        manager.mutate_or_delete_object(&policy, &broker, &prof, &del_dec, &del_ctx),
        Err(UsfError::PolicyDenied { .. })
    ));

    FsConformanceEvidence::build(
        "ev-fs-evd-001",
        "FS-EVD-001",
        vec!["FS-I07".to_string()],
        "evd-worm-01",
        "exec-evd1",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "evidência WORM append-only rejeitou sobrescrita e exclusão comum em modo fail-closed",
    )
    .unwrap()
}

#[test]
fn fs_evd_001_worm_append_only_blocks_overwrite_and_delete() {
    let ev = run_fs_evd_001();
    assert_pass_evidence(&ev, "FS-EVD-001");
}

// ============================================================================
// FS-EVD-002: Imunidade de EFFECT_UNKNOWN_QUARANTINED ao GC (FS-I08)
// ============================================================================
fn run_fs_evd_002() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof = build_isolation_profile(
        "exec-evd2",
        "iso-evd2",
        IsolationEnforcementResult::Confirmed,
    );
    let ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-evd2",
        "art-quar-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-quar-01",
    );
    let dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-evd2",
        "art-quar-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-quar-01",
        "iso-evd2",
        "nonce-evd-002",
    );
    manager
        .publish_artifact_simulated_uncertain_outcome(
            &policy,
            &broker,
            &prof,
            &dec,
            &ctx,
            "idem-evd-002-00001",
            b"efeito-em-quarentena",
            true,
        )
        .unwrap();

    // Executa GC apontando para o objeto em EFFECT_UNKNOWN_QUARANTINED
    let report = manager.run_garbage_collection(&["art-quar-01".to_string()]);
    assert!(report.collected_object_ids.is_empty());
    assert_eq!(report.protected_quarantined_object_ids, vec!["art-quar-01"]);
    assert!(manager.get_artifact("art-quar-01").is_some());

    FsConformanceEvidence::build(
        "ev-fs-evd-002",
        "FS-EVD-002",
        vec!["FS-I08".to_string()],
        "art-quar-01",
        "exec-evd2",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "objeto em EFFECT_UNKNOWN_QUARANTINED permaneceu imune ao garbage collector",
    )
    .unwrap()
}

#[test]
fn fs_evd_002_effect_unknown_quarantined_immune_to_gc() {
    let ev = run_fs_evd_002();
    assert_pass_evidence(&ev, "FS-EVD-002");
}

// ============================================================================
// FS-TMP-001: Limpeza segura de /usf/tmp/ por execution_id + lease expirado
// ============================================================================
fn run_fs_tmp_001() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof = build_isolation_profile(
        "exec-tmp1",
        "iso-tmp1",
        IsolationEnforcementResult::Confirmed,
    );
    let create_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-tmp1",
        "tmp-expired-01",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-tmp1/tmp-expired-01",
    );
    let create_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-tmp1",
        "tmp-expired-01",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-tmp1/tmp-expired-01",
        "iso-tmp1",
        "nonce-tmp-001-1",
    );
    manager
        .create_temporary(
            &policy,
            &broker,
            &prof,
            &create_dec,
            &create_ctx,
            "lease-001",
            "2026-12-27T11:59:00Z", // já expirado em relação a NOW_UTC
            "cleanup.tmp.v1",
        )
        .unwrap();

    let clean_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-tmp1",
        "tmp-expired-01",
        FsOperation::TemporaryCleanup,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-tmp1",
    );
    let clean_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-tmp1",
        "tmp-expired-01",
        FsOperation::TemporaryCleanup,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-tmp1",
        "iso-tmp1",
        "nonce-tmp-001-2",
    );
    let report = manager
        .cleanup_temporaries(&policy, &broker, &prof, &clean_dec, &clean_ctx, "exec-tmp1")
        .unwrap();
    assert_eq!(report.cleaned_temporary_ids, vec!["tmp-expired-01"]);
    assert_eq!(
        manager
            .get_temporary("tmp-expired-01")
            .unwrap()
            .reconciliation_state,
        TemporaryObjectState::Cleaned
    );

    FsConformanceEvidence::build(
        "ev-fs-tmp-001",
        "FS-TMP-001",
        vec!["FS-I10".to_string()],
        "tmp-expired-01",
        "exec-tmp1",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "temporário com execution_id correspondente e lease expirado limpo com segurança",
    )
    .unwrap()
}

#[test]
fn fs_tmp_001_safe_cleanup_by_execution_id_and_expired_lease() {
    let ev = run_fs_tmp_001();
    assert_pass_evidence(&ev, "FS-TMP-001");
}

// ============================================================================
// FS-TMP-002: Proteção de temporários ativos, em quarentena e de outra execução
// ============================================================================
fn run_fs_tmp_002() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof1 = build_isolation_profile("exec-t1", "iso-t1", IsolationEnforcementResult::Confirmed);
    let prof2 = build_isolation_profile("exec-t2", "iso-t2", IsolationEnforcementResult::Confirmed);

    // 1. Temporário ativo da exec-t1 (lease no futuro)
    let c1 = make_ctx(
        "principal-a",
        "proj-a",
        "exec-t1",
        "tmp-active",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t1/tmp-active",
    );
    let d1 = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-t1",
        "tmp-active",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t1/tmp-active",
        "iso-t1",
        "nonce-tmp-002-1",
    );
    manager
        .create_temporary(
            &policy,
            &broker,
            &prof1,
            &d1,
            &c1,
            "lease-active",
            "2026-12-27T14:00:00Z",
            "cleanup.tmp.v1",
        )
        .unwrap();

    // 2. Temporário expirado mas em QUARANTINED da exec-t1
    let c2 = make_ctx(
        "principal-a",
        "proj-a",
        "exec-t1",
        "tmp-quar",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t1/tmp-quar",
    );
    let d2 = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-t1",
        "tmp-quar",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t1/tmp-quar",
        "iso-t1",
        "nonce-tmp-002-2",
    );
    manager
        .create_temporary(
            &policy,
            &broker,
            &prof1,
            &d2,
            &c2,
            "lease-quar",
            "2026-12-27T11:00:00Z",
            "cleanup.tmp.v1",
        )
        .unwrap();
    manager.quarantine_temporary("tmp-quar").unwrap();

    // 3. Temporário expirado pertencente a OUTRA execução (exec-t2)
    let c3 = make_ctx(
        "principal-b",
        "proj-b",
        "exec-t2",
        "tmp-other-exec",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t2/tmp-other-exec",
    );
    let d3 = issue_decision(
        &mut policy,
        "principal-b",
        "proj-b",
        "exec-t2",
        "tmp-other-exec",
        FsOperation::TemporaryCreate,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t2/tmp-other-exec",
        "iso-t2",
        "nonce-tmp-002-3",
    );
    manager
        .create_temporary(
            &policy,
            &broker,
            &prof2,
            &d3,
            &c3,
            "lease-other",
            "2026-12-27T11:00:00Z",
            "cleanup.tmp.v1",
        )
        .unwrap();

    // Cleanup para exec-t1 não pode apagar nenhum dos três!
    let clean_ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-t1",
        "tmp-active",
        FsOperation::TemporaryCleanup,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t1",
    );
    let clean_dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-t1",
        "tmp-active",
        FsOperation::TemporaryCleanup,
        FsAccessMode::NativeObjectAccess,
        "/usf/tmp/exec-t1",
        "iso-t1",
        "nonce-tmp-002-4",
    );
    let report = manager
        .cleanup_temporaries(&policy, &broker, &prof1, &clean_dec, &clean_ctx, "exec-t1")
        .unwrap();
    assert!(report.cleaned_temporary_ids.is_empty());
    assert_eq!(report.preserved_temporary_ids.len(), 3);

    FsConformanceEvidence::build(
        "ev-fs-tmp-002",
        "FS-TMP-002",
        vec!["FS-I10".to_string(), "FS-I08".to_string()],
        "tmp-active",
        "exec-t1",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "temporários ativos, em quarentena e de outra execução preservados durante cleanup",
    )
    .unwrap()
}

#[test]
fn fs_tmp_002_active_lease_and_other_execution_protected_not_pid_only() {
    let ev = run_fs_tmp_002();
    assert_pass_evidence(&ev, "FS-TMP-002");
}

// ============================================================================
// FS-REC-001: Reconciliação pós-perda de resposta sem apagar incertezas
// ============================================================================
fn run_fs_rec_001() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof =
        build_isolation_profile("exec-rec", "iso-rec", IsolationEnforcementResult::Confirmed);

    // Caso A: backend confirmou o efeito, mas resposta foi perdida -> reconcilia para RESULT_DURABLE
    let ctx_a = make_ctx(
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-confirmed",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-confirmed",
    );
    let dec_a = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-confirmed",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-confirmed",
        "iso-rec",
        "nonce-rec-001-a",
    );
    manager
        .publish_artifact_simulated_uncertain_outcome(
            &policy,
            &broker,
            &prof,
            &dec_a,
            &ctx_a,
            "idem-rec-001-confirmed",
            b"payload-confirmado-no-wal",
            true,
        )
        .unwrap();

    let rec_ctx_a = make_ctx(
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-confirmed",
        FsOperation::RecoveryReconcile,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-confirmed",
    );
    let rec_dec_a = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-confirmed",
        FsOperation::RecoveryReconcile,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-confirmed",
        "iso-rec",
        "nonce-rec-001-b",
    );
    let outcome_a = manager
        .reconcile_write(
            &policy,
            &broker,
            &prof,
            &rec_dec_a,
            &rec_ctx_a,
            "idem-rec-001-confirmed",
        )
        .unwrap();
    assert_eq!(
        outcome_a.final_write_state,
        WriteLifecycleState::ResultDurable
    );
    assert_eq!(
        outcome_a.publication_state,
        Some(ArtifactPublicationState::Published)
    );
    assert_eq!(outcome_a.evidence.verdict, EvidenceVerdict::Pass);

    // Caso B: efeito ausente/incerto no backend -> preserva RECONCILIATION_REQUIRED sem apagar incerteza
    let ctx_b = make_ctx(
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-uncertain",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-uncertain",
    );
    let dec_b = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-uncertain",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-uncertain",
        "iso-rec",
        "nonce-rec-001-c",
    );
    manager
        .publish_artifact_simulated_uncertain_outcome(
            &policy,
            &broker,
            &prof,
            &dec_b,
            &ctx_b,
            "idem-rec-001-uncertain",
            b"payload-nao-gravado",
            false,
        )
        .unwrap();

    let rec_ctx_b = make_ctx(
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-uncertain",
        FsOperation::RecoveryReconcile,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-uncertain",
    );
    let rec_dec_b = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-rec",
        "art-rec-uncertain",
        FsOperation::RecoveryReconcile,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-rec-uncertain",
        "iso-rec",
        "nonce-rec-001-d",
    );
    let outcome_b = manager
        .reconcile_write(
            &policy,
            &broker,
            &prof,
            &rec_dec_b,
            &rec_ctx_b,
            "idem-rec-001-uncertain",
        )
        .unwrap();
    assert_eq!(
        outcome_b.final_write_state,
        WriteLifecycleState::ReconciliationRequired
    );
    assert_eq!(
        outcome_b.publication_state,
        Some(ArtifactPublicationState::Unknown)
    );
    assert_eq!(outcome_b.evidence.verdict, EvidenceVerdict::Inconclusive);

    outcome_a.evidence
}

#[test]
fn fs_rec_001_reconcile_post_lost_backend_response_preserves_uncertainty() {
    let ev = run_fs_rec_001();
    assert_pass_evidence(&ev, "FS-REC-001");
}

// ============================================================================
// FS-AUTH-001: PolicyEngine desconectado, bypass direto do backend e replay de nonce
// ============================================================================
fn run_fs_auth_001() -> FsConformanceEvidence {
    let mut policy = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-usf", "secret-broker");
    let mut manager = FilesystemPolicyMountManager::new("mgr-usf", "secret-mgr");

    let prof = build_isolation_profile(
        "exec-auth",
        "iso-auth",
        IsolationEnforcementResult::Confirmed,
    );
    let ctx = make_ctx(
        "principal-a",
        "proj-a",
        "exec-auth",
        "art-auth-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-auth-01",
    );
    let dec = issue_decision(
        &mut policy,
        "principal-a",
        "proj-a",
        "exec-auth",
        "art-auth-01",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-a/artifacts/art-auth-01",
        "iso-auth",
        "nonce-auth-001-unique",
    );

    // 1. Desconexão do PolicyEngine -> fail-closed
    policy.set_connected(false);
    assert!(matches!(
        manager.publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &dec,
            &ctx,
            "idem-auth-001-0001",
            b"bloqueado-sem-policy",
        ),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 2. Tentativa de bypass direto ao backend LAB-12 contornando o Manager -> fail-closed
    assert!(matches!(
        manager
            .backend_mut()
            .attempt_direct_write_bypass("projects/proj-a/artifacts/bypass", b"bypass"),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        manager
            .backend()
            .attempt_direct_read_bypass("projects/proj-a/artifacts/bypass"),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 3. Reconecta PolicyEngine: primeira execução com nonce funciona; replay do mesmo nonce falha
    policy.set_connected(true);
    manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &dec,
            &ctx,
            "idem-auth-001-0001",
            b"ok-com-policy",
        )
        .expect("primeira execução com PolicyEngine conectado deve suceder");

    let replay_err = manager
        .authorize_operation(&policy, &broker, &prof, &dec, &ctx)
        .expect_err("replay de nonce deve falhar fail-closed");
    assert!(matches!(replay_err, UsfError::PolicyDenied { .. }));

    FsConformanceEvidence::build(
        "ev-fs-auth-001",
        "FS-AUTH-001",
        vec![
            "FS-I01".to_string(),
            "FS-I02".to_string(),
            "FS-I14".to_string(),
        ],
        "art-auth-01",
        "exec-auth",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "PolicyEngine desconectado, bypass direto do backend e replay de nonce bloqueados fail-closed",
    )
    .unwrap()
}

#[test]
fn fs_auth_001_disconnected_policy_engine_direct_bypass_and_nonce_replay_rejected() {
    let ev = run_fs_auth_001();
    assert_pass_evidence(&ev, "FS-AUTH-001");
}

// ============================================================================
// FS-STATE-001: Máquina de estados de escrita monotônica + EvidenceVerdict fechado
// ============================================================================
fn run_fs_state_001() -> FsConformanceEvidence {
    // 1. Transição monotônica válida
    let s1 = WriteLifecycleState::IntentDurable
        .transition(WriteLifecycleState::EffectStarted)
        .unwrap();
    let s2 = s1.transition(WriteLifecycleState::EffectConfirmed).unwrap();
    let s3 = s2.transition(WriteLifecycleState::ResultDurable).unwrap();
    assert_eq!(s3, WriteLifecycleState::ResultDurable);

    // 2. Transições inválidas (pulo de estado e regressão) rejeitadas fail-closed
    assert!(WriteLifecycleState::IntentDurable
        .transition(WriteLifecycleState::EffectConfirmed)
        .is_err());
    assert!(WriteLifecycleState::IntentDurable
        .transition(WriteLifecycleState::ResultDurable)
        .is_err());
    assert!(WriteLifecycleState::EffectStarted
        .transition(WriteLifecycleState::ResultDurable)
        .is_err());
    assert!(WriteLifecycleState::ResultDurable
        .transition(WriteLifecycleState::EffectStarted)
        .is_err());

    // 3. Validação fechada de EvidenceVerdict (inclui BLOCKED e INVALID) e FsConformanceEvidence
    for (raw, expected) in [
        ("\"PASS\"", EvidenceVerdict::Pass),
        ("\"FAIL\"", EvidenceVerdict::Fail),
        ("\"INCONCLUSIVE\"", EvidenceVerdict::Inconclusive),
        ("\"NOT_RUN\"", EvidenceVerdict::NotRun),
        ("\"BLOCKED\"", EvidenceVerdict::Blocked),
        ("\"INVALID\"", EvidenceVerdict::Invalid),
    ] {
        let parsed: EvidenceVerdict = parse_closed_json(raw.as_bytes()).unwrap();
        assert_eq!(parsed, expected);
    }
    assert!(parse_closed_json::<EvidenceVerdict>(b"\"UNKNOWN_VERDICT\"").is_err());

    // Rejeita campo extra em FsConformanceEvidence (deny_unknown_fields)
    let ev = FsConformanceEvidence::build(
        "ev-fs-state-001",
        "FS-STATE-001",
        vec!["FS-I06".to_string(), "FS-I11".to_string()],
        "write-fsm",
        "exec-state",
        EvidenceVerdict::Pass,
        NOW_UTC,
        "máquina de estados monotônica de escrita e EvidenceVerdict fechado validados",
    )
    .unwrap();
    let mut val = serde_json::to_value(&ev).unwrap();
    val.as_object_mut()
        .unwrap()
        .insert("extra_field".to_string(), serde_json::json!(true));
    let raw_extra = serde_json::to_vec(&val).unwrap();
    assert!(matches!(
        parse_closed_json::<FsConformanceEvidence>(&raw_extra),
        Err(UsfError::SchemaValidation { .. })
    ));

    ev
}

#[test]
fn fs_state_001_write_lifecycle_monotonic_and_closed_evidence_verdict_validation() {
    let ev = run_fs_state_001();
    assert_pass_evidence(&ev, "FS-STATE-001");
}

// ============================================================================
// Verificação agregada: 14/14 PASS + 19 FsOperation + Matriz FHS de 15 caminhos
// ============================================================================
#[test]
fn fs_hierarchy_v02_all_14_mandatory_evidences_pass_and_closed_catalogs_valid() {
    let all_evidences = [
        run_fs_conf_001(),
        run_fs_conf_002(),
        run_fs_conf_003(),
        run_fs_conf_004(),
        run_fs_art_001(),
        run_fs_art_002(),
        run_fs_art_003(),
        run_fs_evd_001(),
        run_fs_evd_002(),
        run_fs_tmp_001(),
        run_fs_tmp_002(),
        run_fs_rec_001(),
        run_fs_auth_001(),
        run_fs_state_001(),
    ];
    assert_eq!(all_evidences.len(), 14);
    for ev in &all_evidences {
        ev.validate()
            .expect("evidência estruturada deve ser válida");
        assert_eq!(ev.verdict, EvidenceVerdict::Pass);
    }

    // 19 operações exatas com round-trip fechado
    assert_eq!(FsOperation::ALL.len(), 19);
    for op in FsOperation::ALL {
        let serialized = serde_json::to_string(&op).unwrap();
        assert_eq!(serialized, format!("\"{}\"", op.as_str()));
        let parsed: FsOperation = parse_closed_json(serialized.as_bytes()).unwrap();
        assert_eq!(parsed, op);
    }
    assert!(parse_closed_json::<FsOperation>(b"\"fs.object.unknown\"").is_err());

    // Matriz FHS de 15 caminhos (8 granulares + 7 complementares)
    let policy_15 =
        FhsMountPolicy::strict_for_zone(TrustZone::Z2).with_default_complementary_matrix();
    policy_15.validate(TrustZone::Z2).unwrap();
    assert_eq!(policy_15.fhs_compatibility_matrix.len(), 7);
    for path in FHS_COMPLEMENTARY_PATHS {
        assert!(policy_15.fhs_compatibility_matrix.contains_key(path));
    }

    // Caminho fora dos 7 complementares em fhs_compatibility_matrix falha fail-closed
    let mut bad_policy = policy_15.clone();
    bad_policy
        .fhs_compatibility_matrix
        .insert("/invalid".to_string(), FhsCompatibilityState::Unsupported);
    assert!(matches!(
        bad_policy.validate(TrustZone::Z2),
        Err(UsfError::SchemaValidation { .. })
    ));

    // FilesystemObjectDescriptor exige project_id salvo is_authorized_global == true
    let bad_desc = FilesystemObjectDescriptor {
        schema_version: SCHEMA_FS_OBJECT_DESCRIPTOR_V1.to_string(),
        object_id: "obj-no-proj".to_string(),
        project_id: None,
        is_authorized_global: false,
        owner_principal: "principal-a".to_string(),
        storage_class: FsStorageClass::DurableMutable,
        retention_policy_id: "ret-1".to_string(),
        durability_class: FsDurabilityClass::ZoneLocal,
        deletion_authority: "auth-1".to_string(),
        recovery_policy_id: "rec-1".to_string(),
        integrity_algorithm: FsIntegrityAlgorithm::Sha256,
        content_digest: None,
        creation_execution_id: Some("exec-1".to_string()),
        object_state: FsObjectState::Staged,
    };
    assert!(matches!(
        bad_desc.validate(),
        Err(UsfError::SchemaValidation { .. })
    ));
}
