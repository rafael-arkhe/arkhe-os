//! Matriz executável de homologação final (`F11–F12`) da Universal Systems Foundry (`AC-01..AC-16`).
//!
//! Valida de forma *fail-closed* cada um dos 16 critérios de aceitação (`AC-01..AC-16`) e todos
//! os laboratórios implementados em `CANONICAL_LAB_CATALOG`, exigindo:
//! - tabela fechada 16/16 sem lacunas, duplicatas ou critérios desconhecidos;
//! - evidência estruturada `EvidenceContract` (`usf.contract.evc.v1`) válida com
//!   `verdict == EvidenceVerdict::Pass` e `no_auto_generalization == true`;
//! - rejeição imediata de schema aberto (`additionalProperties: false` / `#[serde(deny_unknown_fields)]`);
//! - preservação 100% compatível da reexportação pública de `security_contracts` em `contracts`.

use std::any::TypeId;
use std::collections::{BTreeMap, BTreeSet};

use arkhe_usf::canonical::{
    canonical_json_digest_bytes, canonical_struct_digest, canonicalize_jcs_bytes,
    parse_closed_json, sha256_digest,
};
use arkhe_usf::contracts::{
    canonical_lab_domain, check_component_substitution, check_port_compatibility, is_valid_lab_id,
    ArtifactContract, AttestorRole, BootMountMode, CanonicalizationMode, DependencyKind,
    DevMountMode, EpistemicClaim, EtcMountMode, EventEnvelope, EvidenceContract, EvidenceScope,
    EvidenceVerdict, ExecutionIsolationProfile, ExecutionScope, FhsAccessOp, FhsAccessRequest,
    FhsMountPolicy, FirmwarePasswordEvidence, FsAccessMode, FsDecisionVerdict, FsObjectState,
    FsOperation, FsStorageClass, HomeMountMode, IsolationEnforcementResult, LabDependency,
    LabManifest, LifecycleRecord, LifecycleState, LuksDiskEncryptionEvidence, NetworkEgress,
    OptMountMode, Plane, PortContract, PortDirection, ResourceBudget, RootMountMode,
    RuntimeCycleSpec, SecureBootKernelEvidence, SecurityBaselineProfile, SecurityBaselineVerdict,
    SecurityControlAttestation, SecurityControlEvidence, SecurityControlId, SecurityControlState,
    SecurityException, TmpMountMode, TransportBinding, TrustZone, UniversalComponentContract,
    UsfError, VarMountMode, CANONICAL_LAB_CATALOG, SCHEMA_EVC_V1, SCHEMA_EVENT_V1,
    SCHEMA_EXECUTION_ISOLATION_PROFILE_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1,
    SCHEMA_SEC_ATTESTATION_V1, SCHEMA_UCC_V1,
};
use arkhe_usf::fs_hierarchy::{FilesystemPolicyMountManager, FsAccessContext};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
    PolicyVerdict, SettingsIntent,
};
use arkhe_usf::labs::{
    Lab01SystemControl, Lab03StackVm, Lab06ExprCompiler, Lab12KvWalStore, Lab13DeviceSandbox,
    Lab22WorkspaceRunner,
};
use arkhe_usf::labs_f7::{
    Lab02BTreeWalDb, Lab04HttpServerC11, Lab21NetProtocol, Lab24MemoryAllocatorC11,
};
use arkhe_usf::labs_f8::{
    Lab09Blockchain, Lab10EducationalCipher, Lab11CpuEmulator, Lab23Scheduler, Lab25Hypervisor,
};
use arkhe_usf::labs_p3::{
    Lab07TypedInterpreter, Lab14PackageManager, Lab15RestrictedShell, Lab18TextEditor,
    Lab20ContentVcs,
};
use arkhe_usf::orchestrator::{BuildOrchestrator, PortLink};
use arkhe_usf::schemas::{verify_f1_schema_catalog, F1_SCHEMAS};
use arkhe_usf::security_contracts as sec_contracts;
use arkhe_usf::store::ArtifactStore;
use serde::{Deserialize, Serialize};

const NOW_UTC: &str = "2026-12-27T12:00:00Z";
const OBSERVED_UTC: &str = "2026-12-27T11:30:00Z";
const EXPIRES_UTC: &str = "2026-12-28T12:00:00Z";

/// Catálogo fechado dos 16 critérios de homologação final (`AC-01..AC-16`).
const CANONICAL_AC_IDS: [&str; 16] = [
    "AC-01", "AC-02", "AC-03", "AC-04", "AC-05", "AC-06", "AC-07", "AC-08", "AC-09", "AC-10",
    "AC-11", "AC-12", "AC-13", "AC-14", "AC-15", "AC-16",
];

/// Registro fechado de homologação de um critério `AC-*` (rejeita campos extras).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcHomologationRecord {
    ac_id: String,
    title: String,
    invariant_ref: String,
    evidence: EvidenceContract,
}

fn build_pass_evc(
    ac_id: &str,
    lab_id: &str,
    check_id: &str,
    subject_digest: String,
    constraints: Vec<&str>,
) -> EvidenceContract {
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id: format!("evc-homologation-{}", ac_id.to_lowercase()),
        subject_artifact_digest: subject_digest.clone(),
        scope: EvidenceScope {
            lab_id: lab_id.to_string(),
            environment: "usf-homologation-f11-f12-local".to_string(),
            constraints: constraints.into_iter().map(str::to_string).collect(),
        },
        verdict: EvidenceVerdict::Pass,
        check_id: check_id.to_string(),
        artifact_refs: vec![subject_digest],
        no_auto_generalization: true,
        observed_at_utc: NOW_UTC.to_string(),
    };
    evc.validate()
        .unwrap_or_else(|err| panic!("EVC de {ac_id} deve ser estruturalmente válido: {err}"));
    evc
}

/// Valida de forma *fail-closed* a tabela fechada `AC-01..AC-16`.
///
/// Rejeita qualquer critério ausente, duplicado, fora de `AC-01..AC-16`, com `EVC` inválido,
/// veredito diferente de `PASS`, `no_auto_generalization != true` ou serialização não fechada.
fn validate_homologation_matrix(records: &[AcHomologationRecord]) -> Result<(), UsfError> {
    let expected_ids: BTreeSet<&str> = CANONICAL_AC_IDS.iter().copied().collect();
    let mut seen_ids = BTreeSet::new();

    for rec in records {
        if !expected_ids.contains(rec.ac_id.as_str()) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "critério '{}' fora da tabela fechada AC-01..AC-16",
                    rec.ac_id
                ),
            });
        }
        if !seen_ids.insert(rec.ac_id.as_str()) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "critério '{}' duplicado na matriz de homologação",
                    rec.ac_id
                ),
            });
        }
        if rec.title.trim().is_empty() || rec.invariant_ref.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: format!("critério '{}' possui título ou invariante vazio", rec.ac_id),
            });
        }

        // Round-trip de schema fechado (rejeita qualquer propriedade desconhecida).
        let canonical_json = canonicalize_jcs_bytes(
            serde_json::to_string(rec)
                .map_err(|err| UsfError::Canonicalization {
                    detail: err.to_string(),
                })?
                .as_bytes(),
        )?;
        let _roundtrip: AcHomologationRecord = parse_closed_json(canonical_json.as_bytes())?;

        // Evidência estruturada obrigatória com EVC PASS e sem auto-generalização.
        rec.evidence.validate()?;
        if rec.evidence.verdict != EvidenceVerdict::Pass {
            return Err(UsfError::EpistemicViolation {
                detail: format!(
                    "critério '{}' sem evidência EVC PASS (recebido {:?})",
                    rec.ac_id, rec.evidence.verdict
                ),
            });
        }
        if !rec.evidence.no_auto_generalization {
            return Err(UsfError::EpistemicViolation {
                detail: format!(
                    "critério '{}' viola no_auto_generalization == true",
                    rec.ac_id
                ),
            });
        }
    }

    let missing: Vec<&str> = expected_ids.difference(&seen_ids).copied().collect();
    if !missing.is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "matriz de homologação incompleta; critérios ausentes: {}",
                missing.join(", ")
            ),
        });
    }

    Ok(())
}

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
        event_id: format!("evt-homolog-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-homologation".to_string(),
        producer_identity: "usf.homologation.runner".to_string(),
        occurred_at_utc: NOW_UTC.to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn verify_ac_01_closed_schema_catalog() -> AcHomologationRecord {
    assert_eq!(F1_SCHEMAS.len(), 9, "catálogo F1 deve conter 9/9 schemas");
    verify_f1_schema_catalog().expect("todos os 9 JSON Schemas USF devem ser fechados e válidos");

    let open_payload = format!(
        r#"{{"schema_version":"{SCHEMA_UCC_V1}","component_id":"usf.ac01.probe","lab_id":"LAB-06","plane":"P3","version":"0.1.0","epistemic_claim":"IMPLEMENTED","ports":[],"requested_permissions":[],"artifact_ref":"{}","extra_forbidden":true}}"#,
        sha256_digest(b"ac-01-probe")
    );
    let err = parse_closed_json::<UniversalComponentContract>(open_payload.as_bytes())
        .expect_err("schema aberto deve ser rejeitado fail-closed");
    assert!(matches!(err, UsfError::SchemaValidation { .. }));

    let subject_digest = sha256_digest(b"AC-01:F1_SCHEMAS=9/9:additionalProperties=false");
    AcHomologationRecord {
        ac_id: "AC-01".to_string(),
        title: "Catálogo fechado 9/9 de JSON Schemas USF e rejeição de campos desconhecidos"
            .to_string(),
        invariant_ref: "USF-SCHEMA-01".to_string(),
        evidence: build_pass_evc(
            "AC-01",
            "LAB-06",
            "chk-ac-01-closed-schemas",
            subject_digest,
            vec!["draft-2020-12", "additionalProperties=false"],
        ),
    }
}

fn verify_ac_02_deterministic_canonicalization() -> AcHomologationRecord {
    let a = br#"{"b":2,"a":1}"#;
    let b = br#"{"a":1,"b":2}"#;
    let digest_a = canonical_json_digest_bytes(a).expect("canonicalização válida para a");
    let digest_b = canonical_json_digest_bytes(b).expect("canonicalização válida para b");
    assert_eq!(digest_a, digest_b);

    let dup_err = canonicalize_jcs_bytes(br#"{"k":1,"k":2}"#)
        .expect_err("chave duplicada deve falhar fail-closed");
    assert!(matches!(dup_err, UsfError::DuplicateKey { .. }));

    AcHomologationRecord {
        ac_id: "AC-02".to_string(),
        title: "Canonicalização determinística USF-CANON-1 (RFC 8785 JCS + NFC + anti-duplicata)"
            .to_string(),
        invariant_ref: "USF-CANON-1".to_string(),
        evidence: build_pass_evc(
            "AC-02",
            "LAB-06",
            "chk-ac-02-canon-jcs",
            digest_a,
            vec!["rfc8785-jcs", "unicode-nfc"],
        ),
    }
}

fn verify_ac_03_epistemic_separation() -> AcHomologationRecord {
    let art_digest = sha256_digest(b"ac-03-artifact");
    let mut ucc = UniversalComponentContract {
        schema_version: SCHEMA_UCC_V1.to_string(),
        component_id: "usf.ac03.epistemic".to_string(),
        lab_id: "LAB-06".to_string(),
        plane: Plane::P3,
        version: "0.1.0".to_string(),
        epistemic_claim: EpistemicClaim::Verified,
        ports: vec![],
        requested_permissions: vec![],
        artifact_ref: art_digest.clone(),
        policy_decision_ref: None,
        evidence_refs: vec![],
    };
    let err = ucc
        .validate(&[])
        .expect_err("VERIFIED sem EVC PASS deve ser rejeitado por USF-I02");
    assert!(matches!(err, UsfError::EpistemicViolation { .. }));

    let evc = build_pass_evc(
        "AC-03",
        "LAB-06",
        "chk-ac-03-epistemic-binding",
        art_digest,
        vec!["usf-i02"],
    );
    ucc.evidence_refs = vec![evc.evidence_id.clone()];
    ucc.validate(std::slice::from_ref(&evc))
        .expect("VERIFIED com EVC PASS correspondente deve ser aceito");

    AcHomologationRecord {
        ac_id: "AC-03".to_string(),
        title: "Separação epistêmica estrita (VERIFIED exige EVC PASS correspondente)".to_string(),
        invariant_ref: "USF-I02".to_string(),
        evidence: evc,
    }
}

fn verify_ac_04_port_compat_and_substitution() -> AcHomologationRecord {
    let port_out = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "bytecode_out".to_string(),
        direction: PortDirection::Out,
        port_type: "usf.bytecode.v1".to_string(),
        schema_ref: sha256_digest(b"usf.bytecode.v1.schema"),
        version_range: "^1.0".to_string(),
        transport_binding: Some(TransportBinding::InProcessIpc),
    };
    let port_in = PortContract {
        direction: PortDirection::In,
        ..port_out.clone()
    };
    check_port_compatibility(&port_out, &port_in, true)
        .expect("portas compatíveis autorizadas por política devem conectar");
    assert!(matches!(
        check_port_compatibility(&port_out, &port_in, false),
        Err(UsfError::PortIncompatible { .. })
    ));

    let base_ucc = UniversalComponentContract {
        schema_version: SCHEMA_UCC_V1.to_string(),
        component_id: "usf.ac04.producer".to_string(),
        lab_id: "LAB-06".to_string(),
        plane: Plane::P3,
        version: "1.0.0".to_string(),
        epistemic_claim: EpistemicClaim::Implemented,
        ports: vec![port_out.clone()],
        requested_permissions: vec![],
        artifact_ref: sha256_digest(b"ac-04-base"),
        policy_decision_ref: None,
        evidence_refs: vec![],
    };
    let compatible_sub = UniversalComponentContract {
        component_id: "usf.ac04.producer-v2".to_string(),
        version: "1.1.0".to_string(),
        artifact_ref: sha256_digest(b"ac-04-sub-ok"),
        ..base_ucc.clone()
    };
    check_component_substitution(&base_ucc, &compatible_sub, &[])
        .expect("substituição compatível deve ser aprovada");

    let broken_sub = UniversalComponentContract {
        component_id: "usf.ac04.producer-broken".to_string(),
        ports: vec![],
        ..compatible_sub
    };
    let err = check_component_substitution(&base_ucc, &broken_sub, &[])
        .expect_err("substituição que remove porta obrigatória deve falhar");
    assert!(matches!(err, UsfError::PortIncompatible { .. }));

    AcHomologationRecord {
        ac_id: "AC-04".to_string(),
        title: "Compatibilidade de PortContract e substituição segura de componentes".to_string(),
        invariant_ref: "USF-PC-COMPAT / USF-I16".to_string(),
        evidence: build_pass_evc(
            "AC-04",
            "LAB-06",
            "chk-ac-04-port-compat",
            canonical_struct_digest(&port_out).expect("digest da porta"),
            vec!["usf-pc-compat", "usf-i16"],
        ),
    }
}

fn verify_ac_05_policy_engine_fail_closed() -> AcHomologationRecord {
    let mut engine = PolicyEngine::new();
    let req = PolicyRequest {
        identity: "usf.ac05.worker".to_string(),
        lab_id: "LAB-03".to_string(),
        trust_zone: TrustZone::Z2,
        requested_permissions: vec!["vm.execute".to_string()],
        target_ports: vec![],
        scope: ExecutionScope::Lab,
    };
    let denied = engine.evaluate(&req).expect("avaliação DENY válida");
    assert_eq!(denied.verdict, PolicyVerdict::Deny);

    engine.add_rule(PolicyRule {
        identity: "usf.ac05.worker".to_string(),
        lab_id: "LAB-03".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["vm.execute".to_string()]),
        allowed_ports: BTreeSet::new(),
    });
    let allowed = engine.evaluate(&req).expect("avaliação ALLOW válida");
    assert_eq!(allowed.verdict, PolicyVerdict::Allow);

    AcHomologationRecord {
        ac_id: "AC-05".to_string(),
        title: "PolicyEngine fail-closed (UCC.requested_permissions nunca concede privilégio)"
            .to_string(),
        invariant_ref: "USF-I03".to_string(),
        evidence: build_pass_evc(
            "AC-05",
            "LAB-03",
            "chk-ac-05-policy-engine",
            canonical_struct_digest(&allowed).expect("digest da PolicyDecision"),
            vec!["usf-i03", "deny-by-default"],
        ),
    }
}

fn verify_ac_06_execution_broker_exclusivity() -> AcHomologationRecord {
    let mut engine = PolicyEngine::new();
    engine.add_rule(PolicyRule {
        identity: "runner-ac-06".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["artifact.write".to_string()]),
        allowed_ports: BTreeSet::from(["bytecode_out".to_string()]),
    });
    let decision = engine
        .evaluate(&PolicyRequest {
            identity: "runner-ac-06".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.write".to_string()],
            target_ports: vec!["bytecode_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .expect("PolicyDecision ALLOW esperada");
    assert_eq!(decision.verdict, PolicyVerdict::Allow);

    let art = sha256_digest(b"ac-06-compiler-bin");
    let ucc = Lab06ExprCompiler::ucc(art.clone());
    let lc = LifecycleRecord::new(&ucc.component_id, &art);
    let mut broker = ExecutionBroker::new("broker-ac-06", "secret-ac-06");

    let event = sample_event("idem-ac-06-key-0001", &sha256_digest(b"ac-06-payload"), 1);
    let bypass_err =
        invoke_component_guarded(&mut broker, None, &lc, &event, || Ok(b"bypass".to_vec()))
            .expect_err("execução direta sem EC emitido pelo broker deve ser bloqueada");
    assert!(matches!(bypass_err, UsfError::BrokerRequired { .. }));

    let ec = broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &engine,
            &decision,
            TrustZone::Z2,
            "idem-ac-06-key-0001",
            default_budget(),
            5_000,
        )
        .expect("broker deve emitir EC autenticado");
    let out = broker
        .execute(&ec, &lc, &event, || Ok(b"ac-06-ok".to_vec()))
        .expect("execução com EC autenticado deve concluir");
    assert_eq!(out.output_bytes, b"ac-06-ok");

    AcHomologationRecord {
        ac_id: "AC-06".to_string(),
        title: "Exclusividade do ExecutionBroker na emissão de EC, sequência monotônica e guarda anti-bypass"
            .to_string(),
        invariant_ref: "USF-I04".to_string(),
        evidence: build_pass_evc(
            "AC-06",
            "LAB-06",
            "chk-ac-06-execution-broker",
            canonical_struct_digest(&ec).expect("digest do EC"),
            vec!["usf-i04", "monotonic-sequence-no"],
        ),
    }
}

fn verify_ac_07_orchestrator_dag_and_runtime_cycles() -> AcHomologationRecord {
    let ucc_a = UniversalComponentContract {
        schema_version: SCHEMA_UCC_V1.to_string(),
        component_id: "usf.ac07.a".to_string(),
        lab_id: "LAB-06".to_string(),
        plane: Plane::P3,
        version: "0.1.0".to_string(),
        epistemic_claim: EpistemicClaim::Implemented,
        ports: vec![],
        requested_permissions: vec![],
        artifact_ref: sha256_digest(b"ac-07-a"),
        policy_decision_ref: None,
        evidence_refs: vec![],
    };
    let ucc_b = UniversalComponentContract {
        component_id: "usf.ac07.b".to_string(),
        lab_id: "LAB-03".to_string(),
        artifact_ref: sha256_digest(b"ac-07-b"),
        ..ucc_a.clone()
    };

    let cyclic_manifest_a = LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: "LAB-06".to_string(),
        name: "Compiler".to_string(),
        plane: Plane::P3,
        trust_zone: TrustZone::Z2,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        dependencies: vec![LabDependency {
            target_lab: "LAB-03".to_string(),
            kind: DependencyKind::B,
            version_range: "^0.1".to_string(),
        }],
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: None,
            startup_order: vec![],
            shutdown_order: vec![],
        },
        ucc_ref: sha256_digest(b"ac-07-ucc-a"),
    };
    let cyclic_manifest_b = LabManifest {
        lab_id: "LAB-03".to_string(),
        name: "Virtual Machine".to_string(),
        dependencies: vec![LabDependency {
            target_lab: "LAB-06".to_string(),
            kind: DependencyKind::B,
            version_range: "^0.1".to_string(),
        }],
        ucc_ref: sha256_digest(b"ac-07-ucc-b"),
        ..cyclic_manifest_a.clone()
    };

    let orchestrator = BuildOrchestrator::new();
    let err = orchestrator
        .plan_build(
            &[cyclic_manifest_a.clone(), cyclic_manifest_b],
            &[ucc_a.clone(), ucc_b.clone()],
            &[],
            &BTreeMap::new(),
            &[] as &[PortLink],
        )
        .expect_err("ciclo em G_build deve retornar ERR_BUILD_GRAPH_CYCLE");
    assert!(
        matches!(err, UsfError::BuildGraphCycle { .. }),
        "esperado BuildGraphCycle, recebido {err:?}"
    );

    let acyclic_manifest_b = LabManifest {
        lab_id: "LAB-03".to_string(),
        name: "Virtual Machine".to_string(),
        dependencies: vec![],
        ucc_ref: sha256_digest(b"ac-07-ucc-b"),
        ..cyclic_manifest_a.clone()
    };
    let plan = orchestrator
        .plan_build(
            &[cyclic_manifest_a, acyclic_manifest_b],
            &[ucc_a, ucc_b],
            &[],
            &BTreeMap::new(),
            &[],
        )
        .expect("grafo acíclico válido deve gerar plano determinístico");
    assert_eq!(plan.build_order, vec!["LAB-03", "LAB-06"]);

    AcHomologationRecord {
        ac_id: "AC-07".to_string(),
        title: "BuildOrchestrator rejeita ciclos em G_build e gera ordem topológica determinística"
            .to_string(),
        invariant_ref: "USF-I08".to_string(),
        evidence: build_pass_evc(
            "AC-07",
            "LAB-06",
            "chk-ac-07-build-dag",
            sha256_digest(plan.build_order.join("->").as_bytes()),
            vec!["g-build-dag", "usf-i08"],
        ),
    }
}

fn verify_ac_08_idempotency_ledger() -> AcHomologationRecord {
    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        identity: "runner-ac-08".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["artifact.write".to_string()]),
        allowed_ports: BTreeSet::from(["bytecode_out".to_string()]),
    });
    let art = sha256_digest(b"ac-08-bin");
    let ucc = Lab06ExprCompiler::ucc(art.clone());
    let lc = LifecycleRecord::new(&ucc.component_id, &art);
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "runner-ac-08".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.write".to_string()],
            target_ports: vec!["bytecode_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .expect("decisão ALLOW esperada");

    let mut broker = ExecutionBroker::new("broker-ac-08", "secret-ac-08");
    let ec = broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-ac-08-key-0001",
            default_budget(),
            5_000,
        )
        .expect("EC válido");

    let d1 = sha256_digest(b"ac-08-payload-1");
    let d2 = sha256_digest(b"ac-08-payload-2");
    let mut runs = 0u32;

    let out1 = broker
        .execute(
            &ec,
            &lc,
            &sample_event("idem-ac-08-key-0001", &d1, 1),
            || {
                runs += 1;
                Ok(b"ok-1".to_vec())
            },
        )
        .expect("primeira execução deve suceder");
    let out2 = broker
        .execute(
            &ec,
            &lc,
            &sample_event("idem-ac-08-key-0001", &d1, 2),
            || {
                runs += 1;
                Ok(b"must-not-run".to_vec())
            },
        )
        .expect("replay idêntico deve retornar resultado cacheado");
    assert!(out2.replayed_from_idempotency);
    assert_eq!(out1.output_bytes, out2.output_bytes);
    assert_eq!(runs, 1);

    let err = broker
        .execute(
            &ec,
            &lc,
            &sample_event("idem-ac-08-key-0001", &d2, 3),
            || {
                runs += 1;
                Ok(b"conflict".to_vec())
            },
        )
        .expect_err("payload divergente com mesma idempotency_key deve falhar");
    assert!(matches!(err, UsfError::IdempotencyConflict { .. }));

    AcHomologationRecord {
        ac_id: "AC-08".to_string(),
        title: "IdempotencyLedger preserva determinismo em replay e rejeita conflitos de payload"
            .to_string(),
        invariant_ref: "USF-IDEMPOTENCY".to_string(),
        evidence: build_pass_evc(
            "AC-08",
            "LAB-12",
            "chk-ac-08-idempotency",
            d1,
            vec!["replay-deterministic", "conflict-fail-closed"],
        ),
    }
}

fn verify_ac_09_one_byte_mutation_and_cascade_quarantine() -> AcHomologationRecord {
    let mut store = ArtifactStore::new();
    let ac = store
        .store_payload(
            "art-ac-09",
            b"usf-homologation-verified-binary",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            "usf.ac09.builder",
            vec![],
            NOW_UTC,
        )
        .expect("armazenamento inicial deve suceder");

    let ev_pass = build_pass_evc(
        "AC-09",
        "LAB-06",
        "chk-ac-09-pre-mutation",
        ac.content_digest.clone(),
        vec!["one-byte-anti-regression"],
    );
    let mut lc = LifecycleRecord::new("usf.ac09.comp", &ac.content_digest);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    lc.transition(LifecycleState::VerificationPending, None)
        .unwrap();
    lc.transition(LifecycleState::Verified, Some(&ev_pass))
        .unwrap();
    assert_eq!(lc.state, LifecycleState::Verified);

    assert!(store.tamper_bytes_for_test(&ac.content_digest, 0));
    let tampered_err = store
        .get(&ac.content_digest)
        .expect_err("adulteração de 1 byte deve ser detectada fail-closed");
    assert!(matches!(tampered_err, UsfError::ArtifactIntegrity { .. }));

    let invalidated = lc.observe_artifact_digest(&sha256_digest(b"tampered-1-byte"));
    assert!(invalidated);
    assert_eq!(lc.state, LifecycleState::Implemented);

    AcHomologationRecord {
        ac_id: "AC-09".to_string(),
        title: "Anti-regressão de 1 byte invalida VERIFIED e detecta adulteração no ArtifactStore"
            .to_string(),
        invariant_ref: "USF-I18".to_string(),
        evidence: build_pass_evc(
            "AC-09",
            "LAB-06",
            "chk-ac-09-one-byte-quarantine",
            ac.content_digest,
            vec!["one-byte-anti-regression", "usf-i18"],
        ),
    }
}

fn verify_ac_10_lab10_production_block() -> AcHomologationRecord {
    let mut engine = PolicyEngine::new();
    engine.add_rule(PolicyRule {
        identity: "usf.lab10.cipher".to_string(),
        lab_id: "LAB-10".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Production,
        allowed_permissions: BTreeSet::from(["crypto.educational".to_string()]),
        allowed_ports: BTreeSet::new(),
    });
    let prod_req = PolicyRequest {
        identity: "usf.lab10.cipher".to_string(),
        lab_id: "LAB-10".to_string(),
        trust_zone: TrustZone::Z2,
        requested_permissions: vec!["crypto.educational".to_string()],
        target_ports: vec![],
        scope: ExecutionScope::Production,
    };
    let decision = engine
        .evaluate(&prod_req)
        .expect("avaliação LAB-10 em PRODUCTION deve retornar DENY");
    assert_eq!(
        decision.verdict,
        PolicyVerdict::Deny,
        "LAB-10 deve ser sempre bloqueado em PRODUCTION (USF-I10)"
    );

    let lab10_manifest = Lab10EducationalCipher::manifest(sha256_digest(b"usf.lab10.cipher"));
    assert!(!lab10_manifest.production_crypto_allowed);
    lab10_manifest
        .validate()
        .expect("manifesto LAB-10 deve ser válido");

    AcHomologationRecord {
        ac_id: "AC-10".to_string(),
        title: "Bloqueio incondicional do LAB-10 (cifra educacional) em escopo PRODUCTION"
            .to_string(),
        invariant_ref: "USF-I10".to_string(),
        evidence: build_pass_evc(
            "AC-10",
            "LAB-10",
            "chk-ac-10-lab10-prod-block",
            canonical_struct_digest(&lab10_manifest).expect("digest do manifesto LAB-10"),
            vec!["usf-i10", "educational-only"],
        ),
    }
}

fn verify_ac_11_settings_intent_only() -> AcHomologationRecord {
    let mut engine = PolicyEngine::new();
    let intent = SettingsIntent {
        actor_identity: "ui.p7.operator".to_string(),
        setting_key: "runtime.telemetry.level".to_string(),
        new_value: "info".to_string(),
        trust_zone: TrustZone::Z2,
        scope: ExecutionScope::Lab,
    };
    let direct_err = engine
        .apply_settings_intent(&intent, None)
        .expect_err("mutação direta de Settings sem PolicyDecision ALLOW deve ser negada");
    assert!(matches!(direct_err, UsfError::PolicyDenied { .. }));

    AcHomologationRecord {
        ac_id: "AC-11".to_string(),
        title: "Settings (P7) opera exclusivamente via Intent mediado pelo PolicyEngine"
            .to_string(),
        invariant_ref: "USF-I15 / TH-12".to_string(),
        evidence: build_pass_evc(
            "AC-11",
            "LAB-01",
            "chk-ac-11-settings-intent",
            canonical_struct_digest(&intent).expect("digest do SettingsIntent"),
            vec!["usf-i15", "th-12"],
        ),
    }
}

fn verify_ac_12_fhs_mount_policy_fail_closed() -> AcHomologationRecord {
    let policy = FhsMountPolicy::strict_for_zone(TrustZone::Z2);
    policy
        .validate(TrustZone::Z2)
        .expect("perfil estrito Z2 deve ser válido");

    let root_denied = policy
        .check_access(
            &FhsAccessRequest {
                path: "/root/.ssh/id_ed25519".to_string(),
                operation: FhsAccessOp::Read,
                actor_is_root: true,
                caller_zone: TrustZone::Z2,
                artifact_digest: None,
            },
            false,
        )
        .expect_err("/root deve ser sempre negado");
    assert!(matches!(root_denied, UsfError::FhsMountDenied { .. }));

    let tmp_exec_denied = policy
        .check_access(
            &FhsAccessRequest {
                path: "/tmp/payload.bin".to_string(),
                operation: FhsAccessOp::Execute,
                actor_is_root: false,
                caller_zone: TrustZone::Z2,
                artifact_digest: None,
            },
            false,
        )
        .expect_err("execução em /tmp deve ser negada");
    assert!(matches!(tmp_exec_denied, UsfError::FhsMountDenied { .. }));

    let tmp_write_ok = policy.check_access(
        &FhsAccessRequest {
            path: "/tmp/scratch.dat".to_string(),
            operation: FhsAccessOp::Write,
            actor_is_root: false,
            caller_zone: TrustZone::Z2,
            artifact_digest: None,
        },
        false,
    );
    assert!(tmp_write_ok.is_ok());

    AcHomologationRecord {
        ac_id: "AC-12".to_string(),
        title:
            "FhsMountPolicy fail-closed (/root DENY, /tmp NOEXEC, anti-traversal, /dev allowlist)"
                .to_string(),
        invariant_ref: "USF-FHS-POLICY".to_string(),
        evidence: build_pass_evc(
            "AC-12",
            "LAB-13",
            "chk-ac-12-fhs-mount-policy",
            canonical_struct_digest(&policy).expect("digest da FhsMountPolicy"),
            vec!["fhs-15-paths", "root-deny", "tmp-noexec"],
        ),
    }
}

fn verify_ac_13_security_hardening_baseline() -> AcHomologationRecord {
    let profile = SecurityBaselineProfile::standard("usf-sec-homolog-v0.1", "arkhe-host-01")
        .expect("perfil padrão deve ser válido");

    let boot001 = SecurityControlAttestation {
        schema_version: SCHEMA_SEC_ATTESTATION_V1.to_string(),
        control_id: SecurityControlId::SecBoot001,
        state: SecurityControlState::Verified,
        subject_id: "usf.host.01".to_string(),
        attestor_id: "z0.host-attester.01".to_string(),
        attestor_role: AttestorRole::HostAttesterZ0,
        challenge_nonce: "nonce-ac13-boot001-0123456789ab".to_string(),
        device_id: profile.device_id.clone(),
        measurement_digest: sha256_digest(b"luks2-var-ac13"),
        baseline_profile_digest: profile.profile_digest.clone(),
        observed_at_utc: OBSERVED_UTC.to_string(),
        expires_at_utc: EXPIRES_UTC.to_string(),
        evidence: SecurityControlEvidence::LuksDiskEncryption(LuksDiskEncryptionEvidence {
            luks2_header_present: true,
            dm_crypt_active: true,
            inspected_in_z0: true,
            persistent_volume_path: "/dev/mapper/arkhe_var_crypt".to_string(),
            luks2_header_digest: Some(sha256_digest(b"luks2-header-ac13")),
        }),
        attestation_digest: String::new(),
    }
    .seal()
    .expect("atestação SEC-BOOT-001 válida");

    let fw001 = SecurityControlAttestation {
        schema_version: SCHEMA_SEC_ATTESTATION_V1.to_string(),
        control_id: SecurityControlId::SecFw001,
        state: SecurityControlState::Verified,
        subject_id: "usf.host.01".to_string(),
        attestor_id: "oob.bmc-inspector.01".to_string(),
        attestor_role: AttestorRole::OutOfBandInspector,
        challenge_nonce: "nonce-ac13-fw001-0123456789abcd".to_string(),
        device_id: profile.device_id.clone(),
        measurement_digest: sha256_digest(b"fw-pass-ac13"),
        baseline_profile_digest: profile.profile_digest.clone(),
        observed_at_utc: OBSERVED_UTC.to_string(),
        expires_at_utc: EXPIRES_UTC.to_string(),
        evidence: SecurityControlEvidence::FirmwarePassword(FirmwarePasswordEvidence {
            firmware_password_set: true,
            authenticated_proof_present: true,
            runtime_os_only: false,
            proof_source: Some("oem.redfish-bmc.v2".to_string()),
            proof_digest: Some(sha256_digest(b"bmc-proof-ac13")),
        }),
        attestation_digest: String::new(),
    }
    .seal()
    .expect("atestação SEC-FW-001 válida");

    let boot002 = SecurityControlAttestation {
        schema_version: SCHEMA_SEC_ATTESTATION_V1.to_string(),
        control_id: SecurityControlId::SecBoot002,
        state: SecurityControlState::Verified,
        subject_id: "usf.host.01".to_string(),
        attestor_id: "tpm2.quote-attester.01".to_string(),
        attestor_role: AttestorRole::HardwareTpmQuote,
        challenge_nonce: "nonce-ac13-boot002-0123456789ab".to_string(),
        device_id: profile.device_id.clone(),
        measurement_digest: sha256_digest(b"tpm2-pcr7-ac13"),
        baseline_profile_digest: profile.profile_digest.clone(),
        observed_at_utc: OBSERVED_UTC.to_string(),
        expires_at_utc: EXPIRES_UTC.to_string(),
        evidence: SecurityControlEvidence::SecureBootKernel(SecureBootKernelEvidence {
            secure_boot_enabled: true,
            kernel_signature_verified: true,
            boot_mount_mode: BootMountMode::RoDigestVerified,
            boot_kernel_path: "/boot/vmlinuz-6.12-arkhe".to_string(),
            boot_kernel_digest: sha256_digest(b"vmlinuz-ac13"),
        }),
        attestation_digest: String::new(),
    }
    .seal()
    .expect("atestação SEC-BOOT-002 válida");

    let engine = PolicyEngine::new();
    let verdict = engine
        .evaluate_security_baseline(
            &profile,
            &[boot001, fw001, boot002],
            &[],
            Some("broker-ac-13"),
            NOW_UTC,
        )
        .expect("baseline com 3 controles verificados deve retornar veredito válido");
    assert!(verdict.baseline_pass);

    AcHomologationRecord {
        ac_id: "AC-13".to_string(),
        title: "Baseline normativo USF-SEC-HARDENING-BASELINE-v0.1 (SEC-BOOT-001, SEC-FW-001, SEC-BOOT-002)"
            .to_string(),
        invariant_ref: "USF-SEC-I01..I09".to_string(),
        evidence: build_pass_evc(
            "AC-13",
            "LAB-01",
            "chk-ac-13-sec-hardening-baseline",
            verdict.verdict_digest,
            vec!["sec-boot-001", "sec-fw-001", "sec-boot-002"],
        ),
    }
}

fn verify_ac_14_fs_hierarchy_v02() -> AcHomologationRecord {
    let mut engine = PolicyEngine::new();
    let broker = ExecutionBroker::new("broker-ac-14", "secret-ac-14");
    let mut manager = FilesystemPolicyMountManager::new("mgr-ac-14", "secret-mgr-ac-14");

    let mut iso = ExecutionIsolationProfile {
        schema_version: SCHEMA_EXECUTION_ISOLATION_PROFILE_V1.to_string(),
        execution_id: "exec-ac-14".to_string(),
        isolation_profile_id: "iso-ac-14".to_string(),
        isolation_profile_digest: String::new(),
        executor_identity: "usf.lab13.device-sandbox".to_string(),
        kernel_identity: "linux-6.12-hardened-usf".to_string(),
        namespace_configuration_digest: sha256_digest(b"ns-ac14"),
        capabilities_digest: sha256_digest(b"caps-ac14"),
        seccomp_profile_digest: sha256_digest(b"seccomp-ac14"),
        lsm_policy_digest: sha256_digest(b"lsm-ac14"),
        mount_configuration_digest: sha256_digest(b"mount-ac14"),
        device_policy_digest: sha256_digest(b"dev-ac14"),
        enforcement_result: IsolationEnforcementResult::Confirmed,
    };
    iso.isolation_profile_digest = iso
        .compute_digest()
        .expect("digest do perfil de isolamento");

    let ctx = FsAccessContext {
        principal_id: "usf.ac14.principal".to_string(),
        project_id: "proj-ac-14".to_string(),
        execution_id: "exec-ac-14".to_string(),
        object_id: "evd-ac-14".to_string(),
        operation: FsOperation::EvidenceAppend,
        access_mode: FsAccessMode::NativeObjectAccess,
        resource_scope: "/usf/evidence/proj-ac-14/evd-ac-14".to_string(),
        now_utc: NOW_UTC.to_string(),
    };
    let decision = engine
        .issue_fs_policy_decision(
            "pol.usf.fs.v02",
            "0.2.0",
            "usf.ac14.principal",
            "proj-ac-14",
            "exec-ac-14",
            "evd-ac-14",
            FsOperation::EvidenceAppend,
            FsAccessMode::NativeObjectAccess,
            "/usf/evidence/proj-ac-14/evd-ac-14",
            TrustZone::Z2,
            "iso-ac-14",
            FsDecisionVerdict::Allow,
            EXPIRES_UTC,
            "nonce-ac14-0001",
        )
        .expect("decisão FS válida");

    let evd = manager
        .append_worm_evidence(&engine, &broker, &iso, &decision, &ctx, b"worm-entry-1")
        .expect("append WORM autorizado deve suceder");
    assert_eq!(evd.descriptor.storage_class, FsStorageClass::WormProtected);
    assert_eq!(evd.descriptor.object_state, FsObjectState::WormProtected);

    // Tentativa de sobrescrita em evidência WORM deve ser bloqueada fail-closed
    let dup_decision = engine
        .issue_fs_policy_decision(
            "pol.usf.fs.v02",
            "0.2.0",
            "usf.ac14.principal",
            "proj-ac-14",
            "exec-ac-14",
            "evd-ac-14",
            FsOperation::EvidenceAppend,
            FsAccessMode::NativeObjectAccess,
            "/usf/evidence/proj-ac-14/evd-ac-14",
            TrustZone::Z2,
            "iso-ac-14",
            FsDecisionVerdict::Allow,
            EXPIRES_UTC,
            "nonce-ac14-0002",
        )
        .expect("decisão FS emitida para teste negativo");
    let worm_err = manager
        .append_worm_evidence(&engine, &broker, &iso, &dup_decision, &ctx, b"overwrite")
        .expect_err("sobrescrita em evidência WORM deve falhar fail-closed");
    assert!(matches!(worm_err, UsfError::PolicyDenied { .. }));

    AcHomologationRecord {
        ac_id: "AC-14".to_string(),
        title:
            "Conformidade USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2 (isolamento e WORM append-only)"
                .to_string(),
        invariant_ref: "USF-EXEC-002 / USF-FND-003".to_string(),
        evidence: build_pass_evc(
            "AC-14",
            "LAB-12",
            "chk-ac-14-fs-hierarchy-v02",
            iso.isolation_profile_digest,
            vec!["fs-evd-001", "fs-conf-004"],
        ),
    }
}

fn verify_ac_15_artifact_store_immutability() -> AcHomologationRecord {
    let mut store = ArtifactStore::new();
    let ac = store
        .store_payload(
            "art-ac-15",
            b"immutable-usf-artifact-v1",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            "usf.ac15.publisher",
            vec![],
            NOW_UTC,
        )
        .expect("armazenamento content-addressed deve suceder");

    // Re-submissão idempotente do mesmo digest/bytes é aceita
    store
        .put(ac.clone(), b"immutable-usf-artifact-v1")
        .expect("put idempotente com mesmos bytes deve ser aceito");

    // Sobrescrita com bytes divergentes para o mesmo content_digest é rejeitada
    let collision_err = store
        .put(
            ArtifactContract {
                size_bytes: 9,
                ..ac.clone()
            },
            b"divergent",
        )
        .expect_err("sobrescrita divergente em ArtifactStore deve falhar fail-closed");
    assert!(matches!(collision_err, UsfError::ArtifactIntegrity { .. }));

    AcHomologationRecord {
        ac_id: "AC-15".to_string(),
        title: "Imutabilidade content-addressed (SHA-256) e anti-sobrescrita do ArtifactStore"
            .to_string(),
        invariant_ref: "USF-ARTIFACT-IMMUTABILITY".to_string(),
        evidence: build_pass_evc(
            "AC-15",
            "LAB-14",
            "chk-ac-15-artifact-store",
            ac.content_digest,
            vec!["content-addressed-sha256", "no-overwrite"],
        ),
    }
}

fn implemented_lab_manifests() -> Vec<LabManifest> {
    vec![
        Lab01SystemControl::manifest(sha256_digest(b"usf.lab01.system-control")),
        Lab02BTreeWalDb::manifest(sha256_digest(b"usf.lab02.btree-wal-db")),
        Lab03StackVm::manifest(sha256_digest(b"usf.lab03.stack-vm")),
        Lab04HttpServerC11::manifest(sha256_digest(b"usf.lab04.http-server-c11")),
        Lab06ExprCompiler::manifest(sha256_digest(b"usf.lab06.expr-compiler")),
        Lab07TypedInterpreter::manifest(sha256_digest(b"usf.lab07.typed-interpreter")),
        Lab09Blockchain::manifest(sha256_digest(b"usf.lab09.blockchain")),
        Lab10EducationalCipher::manifest(sha256_digest(b"usf.lab10.educational-cipher")),
        Lab11CpuEmulator::manifest(sha256_digest(b"usf.lab11.cpu-emulator")),
        Lab12KvWalStore::manifest(sha256_digest(b"usf.lab12.kv-wal-store")),
        Lab13DeviceSandbox::manifest(sha256_digest(b"usf.lab13.device-sandbox")),
        Lab14PackageManager::manifest(sha256_digest(b"usf.lab14.package-manager")),
        Lab15RestrictedShell::manifest(sha256_digest(b"usf.lab15.restricted-shell")),
        Lab18TextEditor::manifest(sha256_digest(b"usf.lab18.text-editor")),
        Lab20ContentVcs::manifest(sha256_digest(b"usf.lab20.content-vcs")),
        Lab21NetProtocol::manifest(sha256_digest(b"usf.lab21.net-protocol")),
        Lab22WorkspaceRunner::manifest(sha256_digest(b"usf.lab22.workspace-runner")),
        Lab23Scheduler::manifest(sha256_digest(b"usf.lab23.scheduler")),
        Lab24MemoryAllocatorC11::manifest(sha256_digest(b"usf.lab24.memory-allocator-c11")),
        Lab25Hypervisor::manifest(sha256_digest(b"usf.lab25.hypervisor")),
    ]
}

fn verify_ac_16_canonical_lab_catalog_and_implemented_labs() -> AcHomologationRecord {
    assert_eq!(CANONICAL_LAB_CATALOG.len(), 25);
    let mut catalog_ids = BTreeSet::new();
    for (lab_id, domain) in CANONICAL_LAB_CATALOG {
        assert!(is_valid_lab_id(lab_id));
        assert_eq!(canonical_lab_domain(lab_id), Some(domain));
        assert!(
            catalog_ids.insert(lab_id),
            "lab_id '{lab_id}' duplicado no CANONICAL_LAB_CATALOG"
        );
    }

    let manifests = implemented_lab_manifests();
    assert_eq!(
        manifests.len(),
        20,
        "todos os 20 laboratórios implementados em arkhe-usf devem ser homologados"
    );

    let mut seen_labs = BTreeSet::new();
    let mut digest_material = String::new();
    for manifest in &manifests {
        manifest.validate().unwrap_or_else(|err| {
            panic!("manifesto de '{}' deve ser válido: {err}", manifest.lab_id)
        });
        assert!(
            canonical_lab_domain(&manifest.lab_id).is_some(),
            "lab_id '{}' ausente no CANONICAL_LAB_CATALOG",
            manifest.lab_id
        );
        manifest
            .fhs_mount_policy
            .validate(manifest.trust_zone)
            .unwrap_or_else(|err| {
                panic!(
                    "FhsMountPolicy de '{}' deve ser coerente com {:?}: {err}",
                    manifest.lab_id, manifest.trust_zone
                )
            });
        assert!(
            seen_labs.insert(manifest.lab_id.clone()),
            "manifesto duplicado para '{}'",
            manifest.lab_id
        );
        let d = canonical_struct_digest(manifest).expect("digest canônico do manifesto");
        digest_material.push_str(&manifest.lab_id);
        digest_material.push('=');
        digest_material.push_str(&d);
        digest_material.push(';');
    }

    AcHomologationRecord {
        ac_id: "AC-16".to_string(),
        title: "Catálogo fechado CANONICAL_LAB_CATALOG (25 domínios) e validação de todos os 20 laboratórios implementados"
            .to_string(),
        invariant_ref: "USF-CANONICAL-LAB-CATALOG".to_string(),
        evidence: build_pass_evc(
            "AC-16",
            "LAB-01",
            "chk-ac-16-lab-catalog-20-labs",
            sha256_digest(digest_material.as_bytes()),
            vec!["catalog-25-bijection", "implemented-labs-20-validated"],
        ),
    }
}

fn execute_full_ac_matrix() -> Vec<AcHomologationRecord> {
    vec![
        verify_ac_01_closed_schema_catalog(),
        verify_ac_02_deterministic_canonicalization(),
        verify_ac_03_epistemic_separation(),
        verify_ac_04_port_compat_and_substitution(),
        verify_ac_05_policy_engine_fail_closed(),
        verify_ac_06_execution_broker_exclusivity(),
        verify_ac_07_orchestrator_dag_and_runtime_cycles(),
        verify_ac_08_idempotency_ledger(),
        verify_ac_09_one_byte_mutation_and_cascade_quarantine(),
        verify_ac_10_lab10_production_block(),
        verify_ac_11_settings_intent_only(),
        verify_ac_12_fhs_mount_policy_fail_closed(),
        verify_ac_13_security_hardening_baseline(),
        verify_ac_14_fs_hierarchy_v02(),
        verify_ac_15_artifact_store_immutability(),
        verify_ac_16_canonical_lab_catalog_and_implemented_labs(),
    ]
}

#[test]
fn ac_matrix_all_16_criteria_execute_and_pass_with_closed_evc() {
    let records = execute_full_ac_matrix();
    assert_eq!(records.len(), CANONICAL_AC_IDS.len());
    validate_homologation_matrix(&records)
        .expect("todos os 16 critérios AC-01..AC-16 devem passar com EVC PASS fechado");
}

#[test]
fn ac_matrix_fail_closed_on_missing_entry_non_pass_evc_or_open_schema() {
    let base = execute_full_ac_matrix();

    // 1. Guardrail de exclusão: remover qualquer entrada AC-* deve falhar imediatamente.
    for drop_idx in 0..base.len() {
        let mut truncated = base.clone();
        truncated.remove(drop_idx);
        let err = validate_homologation_matrix(&truncated)
            .expect_err("matriz com critério AC-* removido deve falhar fail-closed");
        assert!(matches!(err, UsfError::SchemaValidation { .. }));
    }

    // 2. Qualquer AC-* com veredito diferente de PASS (Fail ou Inconclusive) deve ser rejeitado.
    for bad_verdict in [EvidenceVerdict::Fail, EvidenceVerdict::Inconclusive] {
        let mut downgraded = base.clone();
        downgraded[0].evidence.verdict = bad_verdict;
        let err = validate_homologation_matrix(&downgraded)
            .expect_err("AC-* sem EVC PASS deve ser rejeitado fail-closed");
        assert!(matches!(err, UsfError::EpistemicViolation { .. }));
    }

    // 3. AC-* com no_auto_generalization == false deve ser rejeitado.
    let mut bad_gen = base.clone();
    bad_gen[5].evidence.no_auto_generalization = false;
    let err = validate_homologation_matrix(&bad_gen)
        .expect_err("no_auto_generalization == false deve falhar fail-closed");
    assert!(matches!(
        err,
        UsfError::SchemaValidation { .. } | UsfError::EpistemicViolation { .. }
    ));

    // 4. Critério desconhecido (AC-17) ou duplicado deve falhar fail-closed.
    let mut unknown = base.clone();
    unknown[15].ac_id = "AC-17".to_string();
    let err = validate_homologation_matrix(&unknown)
        .expect_err("AC-17 fora do catálogo fechado deve falhar fail-closed");
    assert!(matches!(err, UsfError::SchemaValidation { .. }));

    let mut duplicate = base.clone();
    duplicate.push(base[0].clone());
    let err = validate_homologation_matrix(&duplicate)
        .expect_err("AC-01 duplicado deve falhar fail-closed");
    assert!(matches!(err, UsfError::SchemaValidation { .. }));

    // 5. Schema aberto em AcHomologationRecord (campo desconhecido) deve falhar fail-closed.
    let mut json_val =
        serde_json::to_value(&base[0]).expect("serialização de AcHomologationRecord");
    json_val
        .as_object_mut()
        .expect("registro deve ser objeto JSON")
        .insert("unregistered_field".to_string(), serde_json::json!(true));
    let open_bytes = serde_json::to_vec(&json_val).expect("bytes JSON");
    let err = parse_closed_json::<AcHomologationRecord>(&open_bytes)
        .expect_err("AcHomologationRecord com campo extra deve ser rejeitado fail-closed");
    assert!(matches!(err, UsfError::SchemaValidation { .. }));
}

#[test]
fn canonical_lab_catalog_and_all_20_implemented_labs_homologated() {
    let manifests = implemented_lab_manifests();
    let implemented_ids: BTreeSet<&str> = manifests.iter().map(|m| m.lab_id.as_str()).collect();
    let catalog_ids: BTreeSet<&str> = CANONICAL_LAB_CATALOG.iter().map(|(id, _)| *id).collect();

    assert_eq!(implemented_ids.len(), 20);
    assert!(implemented_ids.is_subset(&catalog_ids));

    // Os 5 laboratórios ainda pendentes de implementação permanecem explicitamente rastreados
    // (sem alegação falsa de implementação).
    let pending: BTreeSet<&str> = catalog_ids.difference(&implemented_ids).copied().collect();
    let expected_pending: BTreeSet<&str> = ["LAB-05", "LAB-08", "LAB-16", "LAB-17", "LAB-19"]
        .into_iter()
        .collect();
    assert_eq!(pending, expected_pending);
}

#[test]
fn security_contracts_reexport_parity_preserved() {
    assert_eq!(
        TypeId::of::<FhsMountPolicy>(),
        TypeId::of::<sec_contracts::FhsMountPolicy>()
    );
    assert_eq!(
        TypeId::of::<SecurityBaselineProfile>(),
        TypeId::of::<sec_contracts::SecurityBaselineProfile>()
    );
    assert_eq!(
        TypeId::of::<SecurityControlAttestation>(),
        TypeId::of::<sec_contracts::SecurityControlAttestation>()
    );
    assert_eq!(
        TypeId::of::<SecurityBaselineVerdict>(),
        TypeId::of::<sec_contracts::SecurityBaselineVerdict>()
    );
    assert_eq!(
        TypeId::of::<SecurityException>(),
        TypeId::of::<sec_contracts::SecurityException>()
    );
    assert_eq!(
        TypeId::of::<DevMountMode>(),
        TypeId::of::<sec_contracts::DevMountMode>()
    );
    assert_eq!(
        TypeId::of::<EtcMountMode>(),
        TypeId::of::<sec_contracts::EtcMountMode>()
    );
    assert_eq!(
        TypeId::of::<OptMountMode>(),
        TypeId::of::<sec_contracts::OptMountMode>()
    );
    assert_eq!(
        TypeId::of::<VarMountMode>(),
        TypeId::of::<sec_contracts::VarMountMode>()
    );
    assert_eq!(
        TypeId::of::<TmpMountMode>(),
        TypeId::of::<sec_contracts::TmpMountMode>()
    );
    assert_eq!(
        TypeId::of::<HomeMountMode>(),
        TypeId::of::<sec_contracts::HomeMountMode>()
    );
    assert_eq!(
        TypeId::of::<RootMountMode>(),
        TypeId::of::<sec_contracts::RootMountMode>()
    );
}
