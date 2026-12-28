use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_l10n::Locale;
use arkhe_usf::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{DataSource, MockDataSource};
use arkhe_cli_tui::runner::{draw_with_locale, handle_key};
use arkhe_cli_tui::screens::{
    ArkheUsfJcsExporter, InferState, UsfCategoryFilter, UsfInspectionTarget, UsfJcsExportError,
    UsfJcsExporter, UsfNormativeGateFilter, UsfSubView, CANONICAL_NEG_VECTORS,
    CANONICAL_XCF_FINDINGS, USF_FREEZE_GATE_BANNER, USF_FREEZE_GATE_STATUS,
    USF_POLICY_AUTHORITY_ID, USF_RC4_PROVENANCE_GATE, USF_UI_AUTHORITY_NOTICE,
};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_frame(
    width: u16,
    height: u16,
    app: &mut App,
    infer_state: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("criar terminal de teste");
    terminal
        .draw(|f| draw_with_locale(f, app, infer_state, data, locale))
        .expect("renderizar frame");
    terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect()
}

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relogio valido")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("arkhe-tui-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("criar diretorio temporario");
    dir
}

#[test]
fn s8_category_and_normative_gate_filters_work_across_workspace_neg_and_xcf() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    assert_eq!(app.screen, Screen::UsfStudio);
    assert_eq!(app.usf.current_item_count(""), 25);

    // 1. Filtro por categoria ('f') em Workspace: Família A tem 5 laboratórios canônicos.
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('f')));
    assert_eq!(
        app.usf.filter.category,
        UsfCategoryFilter::ConfinementKernel
    );
    assert_eq!(app.usf.current_item_count(""), 5);
    let ws_filtered = render_frame(160, 34, &mut app, &infer, &data, Locale::PtBr);
    assert!(ws_filtered.contains("LAB-01"));
    assert!(!ws_filtered.contains("LAB-02"));

    // 2. Alterna para catálogo NEG-001..035 via 'n' e reseta filtros
    app.usf.filter.reset();
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('n')));
    assert_eq!(app.usf.active_view, UsfSubView::Conformance);
    assert!(app.usf.conformance_show_neg);
    assert_eq!(CANONICAL_NEG_VECTORS.len(), 35);
    assert_eq!(app.usf.current_item_count(""), 35);

    // Filtra NEG pelo portão ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED via tecla 'g' (3 cliques)
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('g'))); // UsfFnd003
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('g'))); // FreezeNotAuthorized
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('g'))); // Rc4NotRecovered
    assert_eq!(
        app.usf.filter.normative_gate,
        UsfNormativeGateFilter::Rc4NotRecovered
    );
    let rc4_negs = app.usf.filtered_neg_vectors("");
    let rc4_ids: Vec<&str> = rc4_negs.iter().map(|v| v.id).collect();
    assert_eq!(rc4_ids, vec!["NEG-017", "NEG-035"]);

    // Combina portão normativo + busca textual '/' para isolar NEG-017
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('/')));
    for ch in "NEG-017".chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert_eq!(app.usf.current_item_count(&app.filter_query), 1);

    // Esc limpa filtros e restaura todos os 35 vetores NEG
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(app.usf.filter.category, UsfCategoryFilter::All);
    assert_eq!(app.usf.filter.normative_gate, UsfNormativeGateFilter::All);
    assert_eq!(app.usf.current_item_count(&app.filter_query), 35);

    // 3. Em CrossConsistency (XCF-001..009), filtra por portão BLOCKER (4) e MAJOR (5)
    app.usf.set_view(UsfSubView::CrossConsistency);
    assert_eq!(CANONICAL_XCF_FINDINGS.len(), 9);
    assert_eq!(app.usf.current_item_count(""), 9);

    app.usf.filter.normative_gate = UsfNormativeGateFilter::FreezeNotAuthorized;
    let blockers = app.usf.filtered_xcf_findings("");
    assert_eq!(blockers.len(), 4);
    assert!(blockers
        .iter()
        .all(|f| f.severity == "BLOCKER" && f.freeze_blocker));

    app.usf.filter.normative_gate = UsfNormativeGateFilter::MajorFindings;
    let majors = app.usf.filtered_xcf_findings("");
    assert_eq!(majors.len(), 5);
    assert!(majors
        .iter()
        .all(|f| f.severity == "MAJOR" && !f.freeze_blocker));

    app.usf.filter.normative_gate = UsfNormativeGateFilter::Rc4NotRecovered;
    let xcf_rc4 = app.usf.filtered_xcf_findings("");
    assert_eq!(xcf_rc4.len(), 1);
    assert_eq!(xcf_rc4[0].id, "XCF-004");
}

#[test]
fn s8_detailed_inspection_for_neg_vectors_and_xcf_findings_preserves_normative_gates() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));

    // Tela principal S8 exibe todos os 4 portões normativos obrigatórios em pt-BR
    let main_view = render_frame(160, 34, &mut app, &infer, &data, Locale::PtBr);
    assert!(main_view.contains(USF_FREEZE_GATE_BANNER));
    assert!(main_view.contains(USF_FREEZE_GATE_STATUS));
    assert!(main_view.contains("Sem autoridade de segurança"));
    assert!(main_view.contains(USF_POLICY_AUTHORITY_ID));
    assert!(main_view.contains(USF_RC4_PROVENANCE_GATE));

    // 1. Inspeção detalhada de vetor negativo NEG-017
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('n')));
    app.usf.filter.normative_gate = UsfNormativeGateFilter::Rc4NotRecovered;
    app.usf.selected = 0;
    assert!(matches!(
        app.usf.selected_inspection_target(""),
        Some(UsfInspectionTarget::NegVector(v)) if v.id == "NEG-017"
    ));

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    let neg_modal = render_frame(150, 34, &mut app, &infer, &data, Locale::PtBr);
    assert!(neg_modal.contains("INSPETOR VETOR NEG"));
    assert!(neg_modal.contains("NEG-017"));
    assert!(neg_modal.contains("Superfície de Ataque"));
    assert!(neg_modal.contains("Resposta Fail-Closed"));
    assert!(neg_modal.contains(USF_FREEZE_GATE_BANNER));
    assert!(neg_modal.contains("Sem autoridade de segurança"));
    assert!(neg_modal.contains(USF_POLICY_AUTHORITY_ID));
    assert!(neg_modal.contains(USF_RC4_PROVENANCE_GATE));

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // 2. Inspeção detalhada de achado XCF-004
    app.usf.set_view(UsfSubView::CrossConsistency);
    app.usf.filter.normative_gate = UsfNormativeGateFilter::Rc4NotRecovered;
    app.usf.selected = 0;
    assert!(matches!(
        app.usf.selected_inspection_target(""),
        Some(UsfInspectionTarget::XcfFinding(f)) if f.id == "XCF-004"
    ));

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    let xcf_modal = render_frame(150, 34, &mut app, &infer, &data, Locale::PtBr);
    assert!(xcf_modal.contains("INSPETOR ACHADO XCF"));
    assert!(xcf_modal.contains("XCF-004"));
    assert!(xcf_modal.contains("BLOCKER"));
    assert!(xcf_modal.contains("Justificativa"));
    assert!(xcf_modal.contains("Testes Derivados"));
    assert!(xcf_modal.contains("Critério Portão"));
    assert!(xcf_modal.contains(USF_FREEZE_GATE_BANNER));
    assert!(xcf_modal.contains("Sem autoridade de segurança"));
    assert!(xcf_modal.contains(USF_POLICY_AUTHORITY_ID));
    assert!(xcf_modal.contains(USF_RC4_PROVENANCE_GATE));
}

#[test]
fn s8_jcs_rfc8785_export_is_deterministic_and_matches_arkhe_usf_canonical() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    let temp_dir = unique_temp_dir("usf-jcs-ok");
    app.snapshot_dir = Some(temp_dir.clone());

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('n')));
    app.usf.filter.normative_gate = UsfNormativeGateFilter::FreezeNotAuthorized;

    let expected_payload = app.usf.build_jcs_export_payload("");
    let expected_jcs = canonicalize_struct(&expected_payload).expect("canonicalizar payload JCS");
    let expected_digest = canonical_struct_digest(&expected_payload).expect("digest JCS");

    // Dispara exportação determinística via tecla 'e'
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    let artifact_first = app
        .usf
        .last_jcs_export
        .clone()
        .expect("exportação JCS deve registrar artefato");
    assert_eq!(artifact_first.canonical_json, expected_jcs);
    assert_eq!(artifact_first.sha256_digest, expected_digest);
    assert_eq!(
        artifact_first.sha256_digest,
        sha256_digest(artifact_first.canonical_json.as_bytes())
    );
    assert!(app
        .notice_text()
        .is_some_and(|notice| notice.contains("JCS RFC 8785 exportado")));

    // Valida ordenação determinística RFC 8785 (chaves ordenadas lexicograficamente, sem quebras)
    assert!(!artifact_first.canonical_json.contains('\n'));
    assert!(artifact_first
        .canonical_json
        .contains(USF_FREEZE_GATE_BANNER));
    assert!(artifact_first
        .canonical_json
        .contains(USF_UI_AUTHORITY_NOTICE));
    assert!(artifact_first
        .canonical_json
        .contains(USF_RC4_PROVENANCE_GATE));
    let active_pos = artifact_first
        .canonical_json
        .find("\"active_subview\"")
        .expect("campo active_subview");
    let authority_pos = artifact_first
        .canonical_json
        .find("\"authority_notice\"")
        .expect("campo authority_notice");
    let schema_pos = artifact_first
        .canonical_json
        .find("\"schema_version\"")
        .expect("campo schema_version");
    assert!(active_pos < authority_pos && authority_pos < schema_pos);

    // Arquivo persistido em disco deve coincidir byte-a-byte com o JCS canônico
    let digest_hex = expected_digest
        .strip_prefix("sha256:")
        .expect("prefixo sha256:");
    let expected_file = temp_dir.join(format!("usf-s8-jcs-{}.json", &digest_hex[..12]));
    let on_disk = fs::read_to_string(&expected_file).expect("ler arquivo JCS exportado");
    assert_eq!(on_disk, expected_jcs);

    // Segunda exportação com o mesmo estado deve ser 100% determinística
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    let artifact_second = app
        .usf
        .last_jcs_export
        .clone()
        .expect("segunda exportação JCS");
    assert_eq!(artifact_second, artifact_first);

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn s8_jcs_rfc8785_export_fails_closed_on_empty_selection_and_tampered_normative_gates() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    let temp_dir = unique_temp_dir("usf-jcs-failclosed");
    app.snapshot_dir = Some(temp_dir.clone());

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));

    // 1. Filtro textual sem correspondência -> exportação via 'e' falha fechada sem gravar arquivo
    app.filter_query = "FILTRO_INEXISTENTE_XYZ_999".to_string();
    assert_eq!(app.usf.current_item_count(&app.filter_query), 0);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    assert!(app.usf.last_jcs_export.is_none());
    assert!(app
        .notice_text()
        .is_some_and(|n| n.contains("fail-closed") && n.contains("vazia")));
    assert_eq!(
        fs::read_dir(&temp_dir).expect("listar temp_dir").count(),
        0,
        "exportação bloqueada fail-closed não pode gravar arquivos em disco"
    );

    // 2. Adulterações diretas de portões normativos no payload devem falhar fechadas no UsfJcsExporter
    app.filter_query.clear();
    let valid_payload = app.usf.build_jcs_export_payload("");
    let exporter = ArkheUsfJcsExporter;
    assert!(exporter.export_canonical(&valid_payload).is_ok());

    let mut tampered_freeze = valid_payload.clone();
    tampered_freeze.freeze_gate = "Freeze Gate: AUTHORIZED".to_string();
    assert!(matches!(
        exporter.export_canonical(&tampered_freeze),
        Err(UsfJcsExportError::NormativeGateViolation { gate, .. }) if gate == USF_FREEZE_GATE_BANNER
    ));

    let mut tampered_rc4 = valid_payload.clone();
    tampered_rc4.rc4_provenance_gate = "ORIGINAL_RC4_SOURCE_127ED848 = RECOVERED".to_string();
    assert!(matches!(
        exporter.export_canonical(&tampered_rc4),
        Err(UsfJcsExportError::NormativeGateViolation { gate, .. }) if gate == USF_RC4_PROVENANCE_GATE
    ));

    let mut tampered_authority = valid_payload.clone();
    tampered_authority.authority_notice = "Autoridade concedida pela UI".to_string();
    assert!(matches!(
        exporter.export_canonical(&tampered_authority),
        Err(UsfJcsExportError::NormativeGateViolation { gate, .. }) if gate == USF_POLICY_AUTHORITY_ID
    ));

    let mut invalid_dag = valid_payload;
    invalid_dag.dag_cycles = 1;
    assert!(matches!(
        exporter.export_canonical(&invalid_dag),
        Err(UsfJcsExportError::InvalidCatalogIntegrity { .. })
    ));

    let _ = fs::remove_dir_all(&temp_dir);
}
