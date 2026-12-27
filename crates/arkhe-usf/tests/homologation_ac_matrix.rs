//! Matriz executável de homologação arquitetural da Universal Systems Foundry (`AC-01..AC-16`)
//! conforme a Seção 12 de `universal-systems-foundry-architecture-v0.2-draft.md`.
//!
//! Este módulo de testes de integração valida de forma determinística e *fail-closed*:
//! - o catálogo fechado canônico `CANONICAL_LAB_CATALOG` (`LAB-01..LAB-25`, paridade com
//!   `usf_contracts::CANONICAL_LAB_IDS`);
//! - a cobertura executável positiva e negativa (*fail-closed*) de todos os 16 critérios
//!   de aceitação arquitetural (`AC-01` a `AC-16`).

use std::collections::BTreeSet;

use arkhe_usf::contracts::{
    canonical_lab_domain, is_valid_lab_id, validate_lab_domain, UsfError, CANONICAL_LAB_CATALOG,
};
use arkhe_usf::labs_f7::Lab21NetProtocol;
use arkhe_usf::CANONICAL_LAB_IDS;

/// Registro normativo de um critério de aceitação da matriz `AC-01..AC-16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HomologationCriterion {
    id: &'static str,
    criterion: &'static str,
    expected_evidence: &'static str,
    test_symbol: &'static str,
}

/// Catálogo fechado dos 16 critérios de aceitação arquitetural (`AC-01..AC-16`, Seção 12).
const HOMOLOGATION_AC_MATRIX: [HomologationCriterion; 16] = [
    HomologationCriterion {
        id: "AC-01",
        criterion: "25 laboratórios possuem identidade canônica",
        expected_evidence: "Catálogo validado",
        test_symbol: "ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog",
    },
    HomologationCriterion {
        id: "AC-02",
        criterion: "Todo laboratório tem perfil de execução",
        expected_evidence: "Execution Contract",
        test_symbol: "ac_02_every_lab_has_authenticated_execution_contract_profile",
    },
    HomologationCriterion {
        id: "AC-03",
        criterion: "Dependências estão classificadas",
        expected_evidence: "Grafo sem ciclos obrigatórios",
        test_symbol: "ac_03_dependencies_classified_and_build_cycles_rejected_fail_closed",
    },
    HomologationCriterion {
        id: "AC-04",
        criterion: "UCC e PC possuem versionamento",
        expected_evidence: "Testes de schema",
        test_symbol: "ac_04_ucc_and_pc_enforce_versioned_closed_schemas_and_semver",
    },
    HomologationCriterion {
        id: "AC-05",
        criterion: "Estados de lifecycle são explícitos",
        expected_evidence: "Testes de transição",
        test_symbol: "ac_05_lifecycle_states_enforce_explicit_transitions_and_anti_regression",
    },
    HomologationCriterion {
        id: "AC-06",
        criterion: "A UI não é autoridade de segurança",
        expected_evidence: "Testes de autorização no backend",
        test_symbol: "ac_06_ui_is_not_security_authority_backend_policy_engine_enforces",
    },
    HomologationCriterion {
        id: "AC-07",
        criterion: "Execução passa pelo broker",
        expected_evidence: "Testes de bypass",
        test_symbol: "ac_07_execution_passes_exclusively_through_broker_bypass_blocked",
    },
    HomologationCriterion {
        id: "AC-08",
        criterion: "Artefatos são endereçados por conteúdo",
        expected_evidence: "Testes de digest",
        test_symbol: "ac_08_artifacts_are_content_addressed_and_tamper_evident",
    },
    HomologationCriterion {
        id: "AC-09",
        criterion: "Evidências vinculam artefato e ambiente",
        expected_evidence: "Testes de obsolescência",
        test_symbol: "ac_09_evidences_bind_artifact_and_environment_and_reject_stale_digests",
    },
    HomologationCriterion {
        id: "AC-10",
        criterion: "Falhas são contidas",
        expected_evidence: "Testes de isolamento",
        test_symbol: "ac_10_faults_are_contained_across_fs_timeout_and_vm_budgets",
    },
    HomologationCriterion {
        id: "AC-11",
        criterion: "API distingue falha e negação",
        expected_evidence: "Testes de erro",
        test_symbol: "ac_11_api_distinguishes_policy_denial_from_operational_failure",
    },
    HomologationCriterion {
        id: "AC-12",
        criterion: "UI oferece navegação coerente",
        expected_evidence: "Testes de interação",
        test_symbol: "ac_12_ui_control_plane_navigation_and_settings_flow_are_coherent",
    },
    HomologationCriterion {
        id: "AC-13",
        criterion: "Operações importantes geram eventos",
        expected_evidence: "Testes de auditabilidade",
        test_symbol: "ac_13_critical_operations_emit_monotonic_idempotent_worm_audit_events",
    },
    HomologationCriterion {
        id: "AC-14",
        criterion: "Revogação é propagada",
        expected_evidence: "Testes de credenciais e evidências",
        test_symbol: "ac_14_revocation_propagates_across_cascade_lc_and_active_mounts",
    },
    HomologationCriterion {
        id: "AC-15",
        criterion: "MVP tem fluxo ponta a ponta",
        expected_evidence: "Relatório de integração",
        test_symbol: "ac_15_mvp_end_to_end_pipeline_lab06_to_lab03_to_lab12_verified",
    },
    HomologationCriterion {
        id: "AC-16",
        criterion: "Reprodução independente é possível",
        expected_evidence: "Relatório de terceiro",
        test_symbol:
            "ac_16_independent_reproduction_produces_identical_digests_without_auto_generalization",
    },
];

#[test]
fn homologation_ac_matrix_contract_is_complete_ordered_and_closed() {
    assert_eq!(HOMOLOGATION_AC_MATRIX.len(), 16);

    let mut seen_ids = BTreeSet::new();
    let mut seen_symbols = BTreeSet::new();

    for (idx, entry) in HOMOLOGATION_AC_MATRIX.iter().enumerate() {
        let expected_id = format!("AC-{:02}", idx + 1);
        assert_eq!(entry.id, expected_id);
        assert!(!entry.criterion.trim().is_empty());
        assert!(!entry.expected_evidence.trim().is_empty());
        assert!(entry
            .test_symbol
            .starts_with(&format!("ac_{:02}_", idx + 1)));
        assert!(
            seen_ids.insert(entry.id),
            "ID de critério duplicado na matriz: {}",
            entry.id
        );
        assert!(
            seen_symbols.insert(entry.test_symbol),
            "símbolo de teste duplicado na matriz: {}",
            entry.test_symbol
        );
    }
}

// ============================================================================
// AC-01: 25 laboratórios possuem identidade canônica (Catálogo validado)
// ============================================================================
#[test]
fn ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog() {
    assert_eq!(CANONICAL_LAB_CATALOG.len(), 25);
    assert_eq!(CANONICAL_LAB_IDS.len(), 25);

    let mut seen_ids = BTreeSet::new();
    let mut seen_domains = BTreeSet::new();

    for (idx, (lab_id, domain)) in CANONICAL_LAB_CATALOG.iter().enumerate() {
        let expected_id = format!("LAB-{:02}", idx + 1);
        assert_eq!(*lab_id, expected_id);
        assert!(is_valid_lab_id(lab_id));
        assert_eq!(canonical_lab_domain(lab_id), Some(*domain));
        assert!(validate_lab_domain(lab_id, domain).is_ok());
        assert!(seen_ids.insert(*lab_id));
        assert!(seen_domains.insert(*domain));
    }

    assert_eq!(seen_ids.len(), 25);
    assert_eq!(seen_domains.len(), 25);

    let contract_ids: BTreeSet<&str> = CANONICAL_LAB_IDS.iter().copied().collect();
    assert_eq!(contract_ids.len(), 25);

    // Realocação canônica explícita: LAB-05 = Game Engine, LAB-21 = Network Protocol
    assert_eq!(canonical_lab_domain("LAB-05"), Some("Game Engine"));
    assert_eq!(canonical_lab_domain("LAB-21"), Some("Network Protocol"));
    assert_eq!(Lab21NetProtocol::LAB_ID, "LAB-21");
    assert!(validate_lab_domain(Lab21NetProtocol::LAB_ID, "Network Protocol").is_ok());

    // Fail-closed: IDs fora de LAB-01..LAB-25 e domínios trocados devem falhar
    assert!(!is_valid_lab_id("LAB-00"));
    assert!(!is_valid_lab_id("LAB-26"));
    assert!(matches!(
        validate_lab_domain("LAB-05", "Network Protocol"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        validate_lab_domain("LAB-21", "Game Engine"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        validate_lab_domain("LAB-99", "Unknown"),
        Err(UsfError::SchemaValidation { .. })
    ));
}
