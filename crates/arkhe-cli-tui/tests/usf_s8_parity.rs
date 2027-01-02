use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_l10n::Locale;
use arkhe_usf::ac_matrix_telemetry::{
    emit_live_ac_matrix_telemetry, write_telemetry_snapshot_jcs, DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
};
use arkhe_usf::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{DataSource, MockDataSource};
use arkhe_cli_tui::runner::{draw_with_locale, handle_key};
use arkhe_cli_tui::screens::{
    ArkheUsfJcsExporter, InferState, TelemetryFreshnessStatus, UsfCategoryFilter,
    UsfInspectionTarget, UsfJcsExportError, UsfJcsExporter, UsfNormativeGateFilter, UsfSubView,
    CANONICAL_NEG_VECTORS, CANONICAL_XCF_FINDINGS, USF_FREEZE_GATE_BANNER, USF_FREEZE_GATE_STATUS,
    USF_POLICY_AUTHORITY_ID, USF_RC4_PROVENANCE_GATE, USF_TELEMETRY_FAIL_CLOSED_TAG,
    USF_UI_AUTHORITY_NOTICE,
};
use arkhe_cli_tui::theme::Palette;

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

fn render_frame_and_has_verified_green(
    width: u16,
    height: u16,
    app: &mut App,
    infer_state: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> (String, bool) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("criar terminal de teste");
    terminal
        .draw(|f| draw_with_locale(f, app, infer_state, data, locale))
        .expect("renderizar frame");
    let buffer = terminal.backend().buffer();
    let content = buffer.content();
    let w = width as usize;
    let mut s8_start_row = None;
    let mut s8_has_green = false;
    for row in 0..(height as usize) {
        let row_cells = &content[row * w..(row + 1) * w];
        let row_text: String = row_cells.iter().map(|cell| cell.symbol()).collect();
        if s8_start_row.is_none() && row_text.contains("USF P7 · Unified Studio") {
            s8_start_row = Some(row);
        }
        if s8_start_row.is_some()
            && row + 1 < height as usize
            && row_cells.iter().any(|cell| cell.fg == Palette::VERIFIED)
        {
            s8_has_green = true;
        }
    }
    assert!(
        s8_start_row.is_some(),
        "cabeçalho da tela S8 'USF P7 · Unified Studio' não encontrado no buffer"
    );
    let text: String = content.iter().map(|cell| cell.symbol()).collect();
    (text, s8_has_green)
}

#[test]
fn s8_renders_live_verified_ac_matrix_telemetry_with_honest_declared_labs() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    let temp_dir = unique_temp_dir("usf-s8-telemetry-verified");
    let telemetry_path = temp_dir.join("ac_matrix_telemetry.json");

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    assert_eq!(app.screen, Screen::UsfStudio);

    let measured_at = "2026-12-27T12:00:00Z";
    let evaluated_at = "2026-12-27T12:02:00Z";
    let snapshot = emit_live_ac_matrix_telemetry(measured_at, DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
        .expect("emitir telemetria viva AC-01..AC-16");
    write_telemetry_snapshot_jcs(&telemetry_path, &snapshot).expect("gravar snapshot JCS em disco");

    app.usf.load_telemetry_file(&telemetry_path, evaluated_at);
    assert_eq!(
        app.usf.telemetry_evaluation.status,
        TelemetryFreshnessStatus::Verified
    );
    assert_eq!(app.usf.telemetry_evaluation.age_seconds, Some(120));

    let (rendered, has_green) =
        render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        has_green,
        "estado VERIFIED deve destacar telemetria verificada"
    );
    assert!(
        rendered.contains("16/16 AC PASS"),
        "faltou 16/16 AC PASS: {rendered}"
    );
    assert!(
        rendered.contains("25/25 impl (sem pendentes)"),
        "faltou 25/25 impl (sem pendentes): {rendered}"
    );
    assert!(
        !rendered.contains("DECLARED/NOT_RUN"),
        "com 25/25 implementados não deve haver DECLARED/NOT_RUN no banner: {rendered}"
    );
    assert!(
        rendered.contains("idade 120s/900s"),
        "faltou idade da medição: {rendered}"
    );
    let short_digest: String = snapshot.jcs_sha256.chars().take(23).collect();
    assert!(
        rendered.contains(&short_digest),
        "faltou digest jcs_sha256 ({short_digest}): {rendered}"
    );
    assert!(!rendered.contains(USF_TELEMETRY_FAIL_CLOSED_TAG));

    // Portões normativos obrigatórios preservados
    assert!(rendered.contains(USF_FREEZE_GATE_BANNER));
    assert!(rendered.contains("Sem autoridade de segurança"));
    assert!(rendered.contains(USF_POLICY_AUTHORITY_ID));
    assert!(rendered.contains(USF_RC4_PROVENANCE_GATE));

    // LAB-08 e LAB-19 na tabela Workspace aparecem como IMPLEMENTED · PASS · VERIFIED (25/25 fechados)
    app.filter_query = "LAB-08".to_string();
    let lab08_view = render_frame(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        lab08_view.contains("LAB-08") && lab08_view.contains("IMPLEMENTED · PASS · VERIFIED"),
        "LAB-08 deve renderizar IMPLEMENTED · PASS · VERIFIED: {lab08_view}"
    );
    app.filter_query = "LAB-19".to_string();
    let lab19_view = render_frame(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        lab19_view.contains("LAB-19") && lab19_view.contains("IMPLEMENTED · PASS · VERIFIED"),
        "LAB-19 deve renderizar IMPLEMENTED · PASS · VERIFIED: {lab19_view}"
    );
    app.filter_query.clear();

    // Payload JCS exportado preserva telemetry_status = VERIFIED e telemetry_jcs_sha256 real
    let payload = app.usf.build_jcs_export_payload("");
    assert_eq!(payload.telemetry_status, TelemetryFreshnessStatus::Verified);
    assert_eq!(
        payload.telemetry_jcs_sha256.as_deref(),
        Some(snapshot.jcs_sha256.as_str())
    );
    assert!(ArkheUsfJcsExporter.export_canonical(&payload).is_ok());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn s8_fails_closed_when_ac_matrix_telemetry_is_missing() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    let temp_dir = unique_temp_dir("usf-s8-telemetry-missing");
    let nonexistent = temp_dir.join("inexistente_ac_matrix.json");

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    app.usf
        .load_telemetry_file(&nonexistent, "2026-12-27T12:00:00Z");

    assert_eq!(
        app.usf.telemetry_evaluation.status,
        TelemetryFreshnessStatus::FailClosedMissing
    );
    assert!(app.usf.telemetry_evaluation.snapshot.is_none());

    let (rendered, has_green) =
        render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        !has_green,
        "estado FAIL_CLOSED_MISSING jamais pode renderizar prontidão verde"
    );
    assert!(rendered.contains(USF_TELEMETRY_FAIL_CLOSED_TAG));
    assert!(rendered.contains("FAIL_CLOSED_MISSING"));
    assert!(!rendered.contains("16/16 AC PASS"));
    assert!(!rendered.contains("25/25 impl"));

    // Portões normativos obrigatórios preservados
    assert!(rendered.contains(USF_FREEZE_GATE_BANNER));
    assert!(rendered.contains("Sem autoridade de segurança"));
    assert!(rendered.contains(USF_POLICY_AUTHORITY_ID));
    assert!(rendered.contains(USF_RC4_PROVENANCE_GATE));

    let payload = app.usf.build_jcs_export_payload("");
    assert_eq!(
        payload.telemetry_status,
        TelemetryFreshnessStatus::FailClosedMissing
    );
    assert!(payload.telemetry_jcs_sha256.is_none());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn s8_fails_closed_when_ac_matrix_telemetry_is_expired() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));

    // Emite snapshot com TTL de 60s e avalia 120s depois -> FAIL_CLOSED_EXPIRED
    app.usf
        .emit_and_load_live_telemetry("2026-12-27T12:00:00Z", 60, "2026-12-27T12:02:00Z");
    assert_eq!(
        app.usf.telemetry_evaluation.status,
        TelemetryFreshnessStatus::FailClosedExpired
    );
    assert!(app.usf.telemetry_evaluation.snapshot.is_none());

    let (rendered, has_green) =
        render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        !has_green,
        "estado FAIL_CLOSED_EXPIRED jamais pode renderizar prontidão verde"
    );
    assert!(rendered.contains(USF_TELEMETRY_FAIL_CLOSED_TAG));
    assert!(rendered.contains("FAIL_CLOSED_EXPIRED"));
    assert!(rendered.contains("expirada"));
    assert!(!rendered.contains("16/16 AC PASS"));

    assert!(rendered.contains(USF_FREEZE_GATE_BANNER));
    assert!(rendered.contains("Sem autoridade de segurança"));
    assert!(rendered.contains(USF_POLICY_AUTHORITY_ID));
    assert!(rendered.contains(USF_RC4_PROVENANCE_GATE));
}

#[test]
fn s8_fails_closed_when_ac_matrix_telemetry_is_tampered_or_normative_gate_altered() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));

    let measured_at = "2026-12-27T12:00:00Z";
    let evaluated_at = "2026-12-27T12:01:00Z";
    let snapshot = emit_live_ac_matrix_telemetry(measured_at, DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
        .expect("emitir snapshot base");
    let canonical_json = canonicalize_struct(&snapshot).expect("canonicalizar snapshot");

    // 1. Adulteração de 1 byte no JSON canônico -> FAIL_CLOSED_INVALID
    let mut tampered_bytes = canonical_json.into_bytes();
    let pos = tampered_bytes
        .windows(b"LAB-01".len())
        .position(|w| w == b"LAB-01")
        .expect("localizar LAB-01 no JSON");
    tampered_bytes[pos + 5] = b'9';
    app.usf.load_telemetry_json(tampered_bytes, evaluated_at);

    assert_eq!(
        app.usf.telemetry_evaluation.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert!(app.usf.telemetry_evaluation.snapshot.is_none());

    let (rendered_tampered, has_green_tampered) =
        render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(!has_green_tampered);
    assert!(rendered_tampered.contains(USF_TELEMETRY_FAIL_CLOSED_TAG));
    assert!(rendered_tampered.contains("FAIL_CLOSED_INVALID"));
    assert!(!rendered_tampered.contains("16/16 AC PASS"));

    // 2. Portão normativo adulterado no snapshot -> FAIL_CLOSED_INVALID
    let mut tampered_gate = snapshot;
    tampered_gate.normative_gates.freeze_gate = "Freeze Gate: AUTHORIZED".to_string();
    app.usf.load_telemetry_snapshot(tampered_gate, evaluated_at);

    assert_eq!(
        app.usf.telemetry_evaluation.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert!(app.usf.telemetry_evaluation.snapshot.is_none());

    let (rendered_gate, has_green_gate) =
        render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(!has_green_gate);
    assert!(rendered_gate.contains(USF_TELEMETRY_FAIL_CLOSED_TAG));
    assert!(rendered_gate.contains("FAIL_CLOSED_INVALID"));
    assert!(rendered_gate.contains(USF_FREEZE_GATE_BANNER));
    assert!(rendered_gate.contains("Sem autoridade de segurança"));
    assert!(rendered_gate.contains(USF_POLICY_AUTHORITY_ID));
    assert!(rendered_gate.contains(USF_RC4_PROVENANCE_GATE));

    // Exportação JCS também rejeita payload inconsistente (status fail-closed com digest preenchido)
    let mut forged_payload = app.usf.build_jcs_export_payload("");
    forged_payload.telemetry_jcs_sha256 = Some(sha256_digest(b"forged"));
    assert!(matches!(
        ArkheUsfJcsExporter.export_canonical(&forged_payload),
        Err(UsfJcsExportError::InvalidCatalogIntegrity { .. })
    ));
}

#[test]
fn s8_agi_contract_enforces_fail_closed_epistemic_actiongate_modelregistry_and_jcs_gates() {
    use arkhe_cli_tui::screens::{
        evaluate_action_gate_dispatch, evaluate_agi_epistemic_status,
        evaluate_model_registry_action, validate_agi_jcs_payload, ActionGateDispatchRequest,
        ActionGateDispatchVerdict, AgiEpistemicStatus, ModelRegistryActionRequest,
        ModelRegistryOperation, OperationalProfile, TelemetryEvaluation, UsfAgiJcsExportPayload,
        UsfAgiModalKind, UsfAgiTuiSnapshot,
        UsfAgiSubView, UsfTuiFilter, CANONICAL_AGI_ITEMS, DEFAULT_MAX_CALIBRATION_ECE_BP,
        USF_AGI_JCS_EXPORT_SCHEMA_V1, USF_JCS_CANONICALIZATION_ID,
    };

    // 1. Contrato fecha exatamente 4 sub-telas AGI e 4 modais interativos
    assert_eq!(UsfAgiSubView::ALL.len(), 4);
    assert_eq!(UsfAgiModalKind::ALL.len(), 4);
    for subview in UsfAgiSubView::ALL {
        let count = CANONICAL_AGI_ITEMS
            .iter()
            .filter(|item| item.subview == subview)
            .count();
        assert!(
            count >= 5,
            "sub-tela AGI {:?} deve conter itens canônicos completos",
            subview
        );
    }

    // 2. Disciplina epistêmica tau fail-closed (MISSING/EXPIRED/INVALID/HOLD/VERIFIED)
    let missing_eval = TelemetryEvaluation::fail_closed(
        TelemetryFreshnessStatus::FailClosedMissing,
        "2026-12-27T12:00:00Z",
        None,
        "ausente",
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &missing_eval,
            false,
            Some(120),
            Some(180),
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Missing
    );

    let expired_eval = TelemetryEvaluation::fail_closed(
        TelemetryFreshnessStatus::FailClosedExpired,
        "2026-12-27T12:00:00Z",
        Some(1200),
        "expirado",
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &expired_eval,
            false,
            Some(120),
            Some(180),
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Expired
    );

    let invalid_eval = TelemetryEvaluation::fail_closed(
        TelemetryFreshnessStatus::FailClosedInvalid,
        "2026-12-27T12:00:00Z",
        None,
        "inválido",
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &invalid_eval,
            false,
            Some(120),
            Some(180),
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Invalid
    );

    let live_snap =
        emit_live_ac_matrix_telemetry("2026-12-27T12:00:00Z", DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
            .expect("emitir telemetria viva");
    let verified_eval = arkhe_usf::ac_matrix_telemetry::evaluate_telemetry_snapshot(
        Some(&live_snap),
        "2026-12-27T12:01:00Z",
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &verified_eval,
            false,
            None,
            Some(180),
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Hold
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &verified_eval,
            false,
            Some(150),
            None,
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Hold
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &verified_eval,
            false,
            Some(150),
            Some(180),
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Verified
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &verified_eval,
            true,
            Some(150),
            Some(180),
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Hold
    );
    assert_eq!(
        evaluate_agi_epistemic_status(
            &verified_eval,
            false,
            Some(450),
            Some(180),
            DEFAULT_MAX_CALIBRATION_ECE_BP
        ),
        AgiEpistemicStatus::Hold
    );

    // 3. ActionGate G0–G5 bloqueia fail-closed em SAFETY_VETO, G0 (OpenAC+/PQC), consent_scope, tau != VERIFIED, Freeze Gate e G5 (TEE/ZK)
    let veto_decision = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
        action_id: "act-veto".to_string(),
        openac_pqc_verified: true,
        consent_scope: Some("lgpd.audit.read".to_string()),
        safety_veto_active: true,
        epistemic_status: AgiEpistemicStatus::Verified,
        freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        canary_tee_zk_verified: true,
    });
    assert!(veto_decision.blocked);
    assert_eq!(veto_decision.verdict, ActionGateDispatchVerdict::SafetyVeto);

    let no_consent = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
        action_id: "act-no-consent".to_string(),
        openac_pqc_verified: true,
        consent_scope: None,
        safety_veto_active: false,
        epistemic_status: AgiEpistemicStatus::Verified,
        freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        canary_tee_zk_verified: true,
    });
    assert!(no_consent.blocked);
    assert_eq!(
        no_consent.verdict,
        ActionGateDispatchVerdict::RejectedIndeterminate
    );

    let freeze_blocked = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
        action_id: "act-freeze".to_string(),
        openac_pqc_verified: true,
        consent_scope: Some("lgpd.audit.read".to_string()),
        safety_veto_active: false,
        epistemic_status: AgiEpistemicStatus::Verified,
        freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        canary_tee_zk_verified: true,
    });
    assert!(freeze_blocked.blocked);
    assert_eq!(
        freeze_blocked.verdict,
        ActionGateDispatchVerdict::BlockedFreezeGate
    );

    // 4. ModelRegistry bloqueia promote/pin sob Freeze Gate: NOT_AUTHORIZED; resolve somente-leitura exige VERIFIED
    let valid_digest = sha256_digest(b"arkhe-agi-model-v1");
    let promote_res = evaluate_model_registry_action(&ModelRegistryActionRequest {
        operation: ModelRegistryOperation::Promote,
        model_id: "arkhe-agi-core-v1".to_string(),
        digest_sha256: valid_digest.clone(),
        epistemic_status: AgiEpistemicStatus::Verified,
        freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
    });
    assert!(!promote_res.allowed);
    assert_eq!(promote_res.status_code, "BLOCKED_FREEZE_NOT_AUTHORIZED");

    let resolve_missing = evaluate_model_registry_action(&ModelRegistryActionRequest {
        operation: ModelRegistryOperation::Resolve,
        model_id: "arkhe-agi-core-v1".to_string(),
        digest_sha256: valid_digest.clone(),
        epistemic_status: AgiEpistemicStatus::Missing,
        freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
    });
    assert!(!resolve_missing.allowed);
    assert_eq!(resolve_missing.status_code, "REJECTED_INDETERMINATE");

    let resolve_ok = evaluate_model_registry_action(&ModelRegistryActionRequest {
        operation: ModelRegistryOperation::Resolve,
        model_id: "arkhe-agi-core-v1".to_string(),
        digest_sha256: valid_digest,
        epistemic_status: AgiEpistemicStatus::Verified,
        freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
    });
    assert!(resolve_ok.allowed);
    assert_eq!(resolve_ok.status_code, "RESOLVED_READ_ONLY");

    // 5. Validação fail-closed do payload JCS AGI preserva os 4 portões normativos e operational_profile
    let valid_payload: UsfAgiTuiSnapshot = UsfAgiJcsExportPayload {
        schema_version: USF_AGI_JCS_EXPORT_SCHEMA_V1.to_string(),
        canonicalization: USF_JCS_CANONICALIZATION_ID.to_string(),
        authority_notice: USF_UI_AUTHORITY_NOTICE.to_string(),
        policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
        freeze_gate: USF_FREEZE_GATE_BANNER.to_string(),
        freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        rc4_provenance_gate: USF_RC4_PROVENANCE_GATE.to_string(),
        active_agi_subview: UsfAgiSubView::CognitionMemory,
        epistemic_status: AgiEpistemicStatus::Verified,
        operational_profile: OperationalProfile::LocalOnline,
        telemetry_status: TelemetryFreshnessStatus::Verified,
        telemetry_jcs_sha256: Some(live_snap.jcs_sha256),
        filter: UsfTuiFilter::new(),
        filtered_items_count: 1,
        filtered_items: vec![CANONICAL_AGI_ITEMS[0].to_snapshot()],
    };
    assert!(validate_agi_jcs_payload(&valid_payload).is_ok());
    assert_eq!(
        serde_json::to_string(&OperationalProfile::ALL).expect("serialize OperationalProfile::ALL"),
        r#"["LOCAL_ONLINE","LOCAL_OFFLINE","DISTRIBUTED_CONNECTED","DEGRADED","RECOVERY"]"#
    );

    let mut tampered = valid_payload.clone();
    tampered.rc4_provenance_gate = "ORIGINAL_RC4_SOURCE_127ED848 = RECOVERED".to_string();
    assert!(matches!(
        validate_agi_jcs_payload(&tampered),
        Err(UsfJcsExportError::NormativeGateViolation { gate, .. }) if gate == USF_RC4_PROVENANCE_GATE
    ));

    let mut empty = valid_payload;
    empty.filtered_items.clear();
    empty.filtered_items_count = 0;
    assert!(matches!(
        validate_agi_jcs_payload(&empty),
        Err(UsfJcsExportError::EmptyFilteredSelection)
    ));
}

#[test]
fn s8_agi_four_subviews_navigation_filtering_empty_state_and_normative_gates() {
    use arkhe_cli_tui::screens::{AgiEpistemicStatus, UsfAgiSubView};

    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    assert_eq!(app.screen, Screen::UsfStudio);
    assert!(!app.usf.agi_mode);

    // 1. Entra nas sub-telas AGI com 'a' sem quebrar atalhos existentes
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('a')));
    assert!(app.usf.agi_mode);
    assert_eq!(app.usf.agi.active_view, UsfAgiSubView::CognitionMemory);

    // Sem telemetria carregada -> estado estritamente fail-closed (MISSING), sem prontidão verde
    assert_eq!(
        app.usf.agi.epistemic_status(&app.usf.telemetry_evaluation),
        AgiEpistemicStatus::Missing
    );
    let (missing_view, has_green_missing) =
        render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(!has_green_missing);
    assert!(missing_view.contains(USF_TELEMETRY_FAIL_CLOSED_TAG));
    assert!(missing_view.contains("tau=MISSING"));

    // Carrega telemetria viva 25/25 VERIFIED -> sem calibração medida, degrada fail-closed para HOLD (HIPÓTESE)
    assert!(app.usf.agi.dispatch_consent_scope.is_none());
    app.usf.emit_and_load_live_telemetry(
        "2026-12-27T12:00:00Z",
        DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
        "2026-12-27T12:01:00Z",
    );
    assert_eq!(
        app.usf.agi.epistemic_status(&app.usf.telemetry_evaluation),
        AgiEpistemicStatus::Hold
    );
    let (hold_view, has_green_hold) =
        render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(!has_green_hold);
    assert!(hold_view.contains("tau=HOLD"));
    assert!(hold_view.contains("HOLD (HIPÓTESE)"));
    assert!(hold_view.contains("não medido"));
    assert!(!hold_view.contains("180bps"));
    assert!(!hold_view.contains("210bps"));

    // Com calibração medida válida -> estado AGI transita para VERIFIED
    app.usf.agi.calibration_ece_bp = Some(150);
    app.usf.agi.calibration_brier_bp = Some(180);
    assert_eq!(
        app.usf.agi.epistemic_status(&app.usf.telemetry_evaluation),
        AgiEpistemicStatus::Verified
    );

    // Verifica cada uma das 4 sub-telas AGI navegando com ']' / 'l' e valida os 4 portões normativos
    let expected_views = [
        (UsfAgiSubView::CognitionMemory, "ASM-B1..B3", "Dream-RSI"),
        (
            UsfAgiSubView::ExecutionContainment,
            "ACTIONGATE-G0-G5",
            "Virtax / Firecracker",
        ),
        (
            UsfAgiSubView::EvaluationFormalProofs,
            "EVAL-F1..F6",
            "INV-ARKHE-01..18",
        ),
        (
            UsfAgiSubView::AsiGovernanceFederation,
            "MODEL-REGISTRY",
            "ReceiptAnchor",
        ),
    ];

    for (idx, (subview, id_marker, domain_marker)) in expected_views.iter().enumerate() {
        if idx > 0 {
            handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(']')));
        }
        assert_eq!(app.usf.agi.active_view, *subview);
        let (view_text, has_green) =
            render_frame_and_has_verified_green(180, 38, &mut app, &infer, &data, Locale::PtBr);
        assert!(has_green, "telemetria VERIFIED deve refletir tau=VERIFIED");
        assert!(
            view_text.contains(id_marker),
            "sub-tela {:?} deve renderizar {id_marker}: {view_text}",
            subview
        );
        assert!(
            view_text.contains(domain_marker),
            "sub-tela {:?} deve renderizar {domain_marker}: {view_text}",
            subview
        );
        assert!(view_text.contains(USF_FREEZE_GATE_BANNER));
        assert!(view_text.contains("Sem autoridade de segurança"));
        assert!(view_text.contains(USF_POLICY_AUTHORITY_ID));
        assert!(view_text.contains(USF_RC4_PROVENANCE_GATE));
    }

    // Navegação reversa com '[' volta para EvaluationFormalProofs
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('[')));
    assert_eq!(
        app.usf.agi.active_view,
        UsfAgiSubView::EvaluationFormalProofs
    );

    // Filtro textual '/' com estado vazio explícito em pt-BR e limpeza via Esc
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('/')));
    for ch in "SEM_MATCH_AGI_999".chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert_eq!(app.usf.current_item_count(&app.filter_query), 0);
    let empty_view = render_frame(160, 34, &mut app, &infer, &data, Locale::PtBr);
    assert!(empty_view.contains("Nenhum item AGI corresponde ao filtro atual"));

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(app.usf.current_item_count(&app.filter_query), 5);

    // Tecla 'u' retorna às 9 sub-visões clássicas do USF P7
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('u')));
    assert!(!app.usf.agi_mode);
    assert_eq!(app.usf.active_view, UsfSubView::Workspace);
}

#[test]
fn s8_agi_four_interactive_modals_fail_closed_validation_confirm_and_esc_close() {
    use arkhe_cli_tui::app::PendingConfirmModal;
    use arkhe_cli_tui::screens::{
        ActionGateDispatchVerdict, UsfAgiModalKind, UsfAgiSubView, UsfCriticalAction,
    };

    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    app.usf.emit_and_load_live_telemetry(
        "2026-12-27T12:00:00Z",
        DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
        "2026-12-27T12:01:00Z",
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('a')));

    // 1. Modal de Despacho / Simulação ActionGate G0–G5 ('t'):
    // 1a) Por padrão, openac_pqc_verified=false e dispatch_consent_scope=None -> REJECTED_INDETERMINATE em G0 (G_FAIL)
    assert!(!app.usf.agi.openac_pqc_verified);
    assert!(app.usf.agi.dispatch_consent_scope.is_none());
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('t')));
    assert!(app.show_detail);
    assert_eq!(
        app.usf.agi.active_modal,
        Some(UsfAgiModalKind::ActionGateDispatch)
    );
    assert_eq!(
        app.usf
            .agi
            .last_dispatch_decision
            .as_ref()
            .map(|d| d.verdict),
        Some(ActionGateDispatchVerdict::RejectedIndeterminate)
    );
    assert_eq!(app.usf.agi.fail_hold_queue.len(), 1);
    let ag_missing_consent = render_frame(160, 42, &mut app, &infer, &data, Locale::PtBr);
    assert!(ag_missing_consent.contains("agi-dispatch-action"));
    assert!(ag_missing_consent.contains("ACTIONGATE G0–G5"));
    assert!(ag_missing_consent.contains("G0 · OpenAC+"));
    assert!(ag_missing_consent.contains("G5 · TEE / ZK"));
    assert!(ag_missing_consent.contains("G_FAIL / Hold"));
    assert!(ag_missing_consent.contains("REJECTED_INDETERMINATE"));
    assert!(ag_missing_consent.contains("G_FAIL"));
    assert!(ag_missing_consent.contains("Virtax / Firecracker"));
    assert!(ag_missing_consent.contains("G0"));
    assert!(ag_missing_consent.contains("G5"));
    assert!(ag_missing_consent.contains("Virtax"));
    assert!(ag_missing_consent.contains("BLOQUEADA"));
    assert!(ag_missing_consent.contains(USF_FREEZE_GATE_BANNER));
    assert!(ag_missing_consent.contains("Sem autoridade de segurança"));
    assert!(ag_missing_consent.contains(USF_POLICY_AUTHORITY_ID));
    assert!(ag_missing_consent.contains(USF_RC4_PROVENANCE_GATE));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // 1b) Com OpenAC+/PQC verificado, consent_scope presente e calibração medida -> bloqueado fail-closed em G4 por Freeze Gate: NOT_AUTHORIZED
    app.usf.agi.openac_pqc_verified = true;
    app.usf.agi.dispatch_consent_scope = Some("lgpd.audit.read".to_string());
    app.usf.agi.calibration_ece_bp = Some(150);
    app.usf.agi.calibration_brier_bp = Some(180);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('t')));
    assert_eq!(
        app.usf
            .agi
            .last_dispatch_decision
            .as_ref()
            .map(|d| d.verdict),
        Some(ActionGateDispatchVerdict::BlockedFreezeGate)
    );
    assert!(
        !app.usf.agi.hold_queue.is_empty(),
        "decisão bloqueada deve popular a fila dedicada G_FAIL / Hold"
    );
    let ag_freeze = render_frame(160, 42, &mut app, &infer, &data, Locale::PtBr);
    assert!(ag_freeze.contains("BLOCKED_FREEZE_GATE"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // 1c) Sub-tela Execução & Contenção exibe funil G0..G5, fila G_FAIL / Hold, Virtax e Split-View Artifacts
    app.usf.agi.active_view = UsfAgiSubView::ExecutionContainment;
    app.usf.agi.toggle_split_view();
    assert!(app.usf.agi.split_view_open);
    let split_view_frame = render_frame(180, 40, &mut app, &infer, &data, Locale::PtBr);
    assert!(split_view_frame.contains("ActionGate G0–G5"));
    assert!(split_view_frame.contains("G_FAIL/Hold"));
    assert!(split_view_frame.contains("Virtax"));
    assert!(split_view_frame.contains("Split-View Artifacts"));
    assert!(split_view_frame.contains("[lean4-wasm]"));
    app.usf.agi.next_split_artifact();
    let split_diff_frame = render_frame(180, 40, &mut app, &infer, &data, Locale::PtBr);
    assert!(split_diff_frame.contains("[diff]"));
    app.usf.agi.toggle_split_view();
    assert!(!app.usf.agi.split_view_open);

    // 2. Modal de Contenção / Kill-Switch & Rollback ('z') + confirmação explícita ('c' -> 'n'/'y')
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('z')));
    assert!(app.show_detail);
    assert_eq!(
        app.usf.agi.active_modal,
        Some(UsfAgiModalKind::ContainmentKillSwitch)
    );
    let contain_modal = render_frame(160, 36, &mut app, &infer, &data, Locale::PtBr);
    assert!(contain_modal.contains("agi-containment-control"));
    assert!(contain_modal.contains("CONTENÇÃO / KILL-SWITCH"));
    assert!(contain_modal.contains("InterruptAuthority"));
    assert!(contain_modal.contains("ContainmentGate"));
    assert!(contain_modal.contains("Quarentena de Peer P2P"));
    assert!(contain_modal.contains("Seam S7"));
    assert!(contain_modal.contains("RollbackManager"));
    assert!(contain_modal.contains("ACK != STOPPED"));
    assert!(contain_modal.contains(USF_FREEZE_GATE_BANNER));
    assert!(contain_modal.contains(USF_RC4_PROVENANCE_GATE));

    // Sem motivo obrigatório, pressionar 'c' falha fechado e não abre confirmação
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('c')));
    assert!(app.pending_confirm.is_none());
    assert_eq!(app.usf.agi.containment_executions, 0);
    assert!(app
        .notice_text()
        .is_some_and(|n| n.contains("REJECTED_MISSING_REASON")));

    // Informando motivo obrigatório, pressionar 'c' exige confirmação explícita; cancelar com 'n' não executa
    app.usf.agi.containment_reason = "Incidente de contenção auditado em S8".to_string();
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('c')));
    assert!(matches!(
        app.pending_confirm,
        Some(PendingConfirmModal::UsfCriticalAction(
            UsfCriticalAction::AgiContainment { .. }
        ))
    ));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('n')));
    assert!(app.pending_confirm.is_none());
    assert_eq!(app.usf.agi.containment_executions, 0);

    // Confirmar com 'y' executa a contenção e registra auditoria (mantendo ACK != STOPPED)
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('c')));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    assert!(app.pending_confirm.is_none());
    assert_eq!(app.usf.agi.containment_executions, 1);
    assert!(
        !app.usf.agi.worker_suspension_state.is_stopped(),
        "ACK recebido na contenção nunca equivale a STOPPED"
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // 3. Modal Inspetor de Recibo JCS, Prova Formal & Ablação ACAL (Enter sobre item selecionado)
    app.usf.agi.set_view(UsfAgiSubView::EvaluationFormalProofs);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    let inspector_modal = render_frame(160, 36, &mut app, &infer, &data, Locale::PtBr);
    assert!(inspector_modal.contains("INSPETOR DE RECIBO JCS, PROVA FORMAL & ABLAÇÃO ACAL"));
    assert!(inspector_modal.contains("EVAL-F1..F6"));
    assert!(inspector_modal.contains("Lean4::"));
    assert!(inspector_modal.contains("ACAL-EVAL-01"));
    assert!(inspector_modal.contains(USF_FREEZE_GATE_BANNER));
    assert!(inspector_modal.contains(USF_RC4_PROVENANCE_GATE));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // 4. Modal de Promoção / Pin no ModelRegistry ('p') com bloqueio normativo sob Freeze Gate
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('p')));
    assert!(app.show_detail);
    assert_eq!(
        app.usf.agi.active_modal,
        Some(UsfAgiModalKind::ModelRegistryPromotePin)
    );
    let registry_modal = render_frame(160, 36, &mut app, &infer, &data, Locale::PtBr);
    assert!(registry_modal.contains("PROMOÇÃO / PIN NO MODELREGISTRY"));
    assert!(registry_modal.contains("BLOCKED_FREEZE_NOT_AUTHORIZED"));
    assert!(registry_modal.contains("autorizado=NÃO"));
    assert!(registry_modal.contains(USF_FREEZE_GATE_BANNER));
    assert!(registry_modal.contains("Sem autoridade de segurança"));
    assert!(registry_modal.contains(USF_POLICY_AUTHORITY_ID));
    assert!(registry_modal.contains(USF_RC4_PROVENANCE_GATE));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);
}

#[test]
fn s8_agi_jcs_rfc8785_export_is_deterministic_and_fails_closed_on_empty_or_tampered() {
    use arkhe_cli_tui::screens::{ArkheUsfAgiJcsExporter, UsfAgiJcsExporter};

    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    let temp_dir = unique_temp_dir("usf-agi-jcs");
    app.snapshot_dir = Some(temp_dir.clone());

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    app.usf.emit_and_load_live_telemetry(
        "2026-12-27T12:00:00Z",
        DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
        "2026-12-27T12:01:00Z",
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('a')));

    let effective = app.usf.effective_filter("");
    let expected_payload = app
        .usf
        .agi
        .build_jcs_export_payload(&effective, &app.usf.telemetry_evaluation);
    let expected_jcs =
        canonicalize_struct(&expected_payload).expect("canonicalizar payload AGI JCS");
    let expected_digest = canonical_struct_digest(&expected_payload).expect("digest AGI JCS");

    // Tecla 'e' no modo AGI exporta RFC 8785 JCS determinístico via arkhe_usf::canonical
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    let artifact_first = app
        .usf
        .agi
        .last_agi_jcs_export
        .clone()
        .expect("exportação JCS AGI deve gravar artefato");
    assert_eq!(artifact_first.canonical_json, expected_jcs);
    assert_eq!(artifact_first.sha256_digest, expected_digest);
    assert!(artifact_first
        .canonical_json
        .contains(USF_FREEZE_GATE_BANNER));
    assert!(artifact_first
        .canonical_json
        .contains(USF_UI_AUTHORITY_NOTICE));
    assert!(artifact_first
        .canonical_json
        .contains(USF_RC4_PROVENANCE_GATE));

    // Exportação repetida é 100% determinística
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    assert_eq!(
        app.usf.agi.last_agi_jcs_export.as_ref(),
        Some(&artifact_first)
    );

    // Seleção vazia falha fechada sem gravar novo arquivo
    let files_before = fs::read_dir(&temp_dir).expect("listar temp_dir").count();
    app.filter_query = "FILTRO_VAZIO_AGI_000".to_string();
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    assert_eq!(
        fs::read_dir(&temp_dir).expect("listar temp_dir").count(),
        files_before
    );
    assert!(app
        .notice_text()
        .is_some_and(|n| n.contains("fail-closed") && n.contains("vazia")));

    // Adulteração de portão normativo falha fechada no ArkheUsfAgiJcsExporter
    let mut tampered = expected_payload;
    tampered.freeze_gate = "Freeze Gate: AUTHORIZED".to_string();
    assert!(matches!(
        ArkheUsfAgiJcsExporter.export_agi_canonical(&tampered),
        Err(UsfJcsExportError::NormativeGateViolation { gate, .. }) if gate == USF_FREEZE_GATE_BANNER
    ));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn s8_agi_default_state_fails_closed_without_fabricated_calibration_or_consent() {
    use arkhe_cli_tui::screens::{AgiEpistemicStatus, UsfAgiState};

    let live_snap =
        emit_live_ac_matrix_telemetry("2026-12-27T12:00:00Z", DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
            .expect("emitir telemetria viva");
    let verified_telemetry = arkhe_usf::ac_matrix_telemetry::evaluate_telemetry_snapshot(
        Some(&live_snap),
        "2026-12-27T12:01:00Z",
    );

    let mut state = UsfAgiState::new();
    assert!(state.calibration_ece_bp.is_none());
    assert!(state.calibration_brier_bp.is_none());
    assert!(state.dispatch_consent_scope.is_none());
    assert_eq!(
        state.epistemic_status(&verified_telemetry),
        AgiEpistemicStatus::Hold
    );

    let (hold_banner, _) = state.telemetry_banner_text_and_style(&verified_telemetry);
    assert!(hold_banner.contains("tau=HOLD"));
    assert!(hold_banner.contains("HOLD (HIPÓTESE)"));
    assert!(hold_banner.contains("ECE=não medido/"));
    assert!(hold_banner.contains("Brier=não medido"));
    assert!(!hold_banner.contains("180bps"));
    assert!(!hold_banner.contains("210bps"));
    assert!(!hold_banner.contains("tau=VERIFIED"));

    // Somente após calibração explícita medida o estado transita para VERIFIED
    state.calibration_ece_bp = Some(150);
    state.calibration_brier_bp = Some(190);
    assert_eq!(
        state.epistemic_status(&verified_telemetry),
        AgiEpistemicStatus::Verified
    );
    let (verified_banner, _) = state.telemetry_banner_text_and_style(&verified_telemetry);
    assert!(verified_banner.contains("tau=VERIFIED"));
    assert!(verified_banner.contains("ECE=150bps"));
    assert!(verified_banner.contains("Brier=190bps"));
}

#[test]
fn s8_command_center_ctrl_k_opens_filters_executes_and_closes_on_escape() {
    use arkhe_cli_tui::screens::{AgiContainmentOperation, UsfAgiModalKind, UsfAgiSubView};

    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    assert_eq!(app.screen, Screen::UsfStudio);

    let ctrl_k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL);

    // 1. Ctrl+K abre o Command Center na TUI S8 e Esc fecha sem efeitos colaterais
    handle_key(&mut app, &mut infer, &data, ctrl_k);
    assert!(app.usf.agi_mode);
    assert!(app.usf.agi.command_palette_open);
    let palette_view = render_frame(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(palette_view.contains("COMMAND CENTER · S8 USF P7 STUDIO (Ctrl+K)"));
    assert!(palette_view.contains("Simulação ≠ Autoridade ≠ AGI Demonstrada"));
    assert!(palette_view.contains("Sessões"));
    assert!(palette_view.contains("ActionGate"));
    assert!(palette_view.contains("WormGraph"));
    assert!(palette_view.contains("Modelos"));
    assert!(palette_view.contains("Contenção"));

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.usf.agi.command_palette_open);
    assert!(!app.show_detail);

    // 2. Ctrl+K -> busca "wormgraph" -> Down para selecionar filtro NEG -> Enter alterna filtro NEG no WormGraph
    handle_key(&mut app, &mut infer, &data, ctrl_k);
    assert!(app.usf.agi.command_palette_open);
    for ch in "wormgraph".chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
    assert!(!app.usf.agi.wormgraph_neg_only);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(!app.usf.agi.command_palette_open);
    assert!(app.usf.agi.wormgraph_neg_only);
    assert!(app
        .usf
        .agi
        .filtered_wormgraph_timeline()
        .iter()
        .all(|n| n.is_neg));

    // 3. Ctrl+K -> busca "quarentena" -> Enter abre agi-containment-control com PeerQuarantine
    handle_key(&mut app, &mut infer, &data, ctrl_k);
    for ch in "quarentena".chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(!app.usf.agi.command_palette_open);
    assert!(app.show_detail);
    assert_eq!(
        app.usf.agi.active_modal,
        Some(UsfAgiModalKind::ContainmentKillSwitch)
    );
    assert_eq!(
        app.usf.agi.containment_operation,
        AgiContainmentOperation::PeerQuarantine
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));

    // 4. Ctrl+K -> busca "a3" -> Enter navega para EvaluationFormalProofs
    handle_key(&mut app, &mut infer, &data, ctrl_k);
    for ch in "a3".chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert_eq!(
        app.usf.agi.active_view,
        UsfAgiSubView::EvaluationFormalProofs
    );
}

#[test]
fn s8_agi_topbar_four_views_p2p_honesty_and_fail_closed_modals_when_tau_not_verified() {
    use arkhe_cli_tui::screens::{
        validate_p2p_honesty, AgiEpistemicStatus, UsfAgiSubView, WorkerSuspensionState,
        ARKHE_JOB_PROTOCOL_V01, SYMMETRIC_NAT_HOLE_PUNCH_LIMIT, USF_EPISTEMIC_SEPARATION_NOTICE,
        USF_LOCAL_BITLLM_ENDPOINT, USF_NATIVE_NODE_LABEL,
    };

    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('a')));

    // Sem telemetria -> tau = MISSING (fail-closed)
    assert_eq!(
        app.usf.agi.epistemic_status(&app.usf.telemetry_evaluation),
        AgiEpistemicStatus::Missing
    );

    // 1. Top Bar epistêmica persistente + DPG S1 + WormGraph NEG na A1
    app.usf
        .agi
        .dpg_s1
        .record_rejection("dpg-001", "Alegação sem recibo JCS", None);
    let a1_view = render_frame(240, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(a1_view.contains(USF_EPISTEMIC_SEPARATION_NOTICE));
    assert!(a1_view.contains(USF_FREEZE_GATE_BANNER));
    assert!(a1_view.contains(USF_NATIVE_NODE_LABEL));
    assert!(a1_view.contains(USF_LOCAL_BITLLM_ENDPOINT));
    assert!(a1_view.contains("tau=MISSING"));
    assert!(a1_view.contains("DPG · S1 REJECTED_UNGROUNDED: 1"));
    assert!(a1_view.contains("Timeline Causal JCS"));

    // 2. Visão A2 exibe Funil ActionGate G0..G5 + G_FAIL
    app.usf.agi.set_view(UsfAgiSubView::ExecutionContainment);
    let a2_view = render_frame(240, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(a2_view.contains("Funil ActionGate G0..G5 + G_FAIL"));

    // 3. Visão A3 exibe Checklist O-06 0/48, 12 Sinais AGITB, Xu-TGR e O-05
    app.usf.agi.set_view(UsfAgiSubView::EvaluationFormalProofs);
    let a3_view = render_frame(240, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(a3_view.contains("Checklist O-06 0/48"));
    assert!(a3_view.contains("12 Sinais AGITB"));
    assert!(a3_view.contains("Xu-TGR"));
    assert!(a3_view.contains("O-05"));

    // 4. Visão A4 exibe estado P2P P0–P8 honesto (I-11: 0 peers mockados)
    app.usf.agi.set_view(UsfAgiSubView::AsiGovernanceFederation);
    assert_eq!(app.usf.agi.p2p_fabric.peers.len(), 0);
    assert_eq!(app.usf.agi.p2p_fabric.active_peer_count(), 0);
    assert!(!app.usf.agi.p2p_fabric.admission.connection_implies_auth);
    assert!(validate_p2p_honesty(&app.usf.agi.p2p_fabric).is_ok());
    let a4_view = render_frame(240, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(a4_view.contains("0 peers (I-11: 0 mockados)"));
    assert!(a4_view.contains(SYMMETRIC_NAT_HOLE_PUNCH_LIMIT));
    assert!(a4_view.contains("DID/Mandate/Bitstring=FAIL_CLOSED"));
    assert!(a4_view.contains(ARKHE_JOB_PROTOCOL_V01));

    // 5. Modais mutáveis bloqueiam estritamente quando tau != VERIFIED (mesmo com motivo/consentimento preenchidos)
    app.usf.agi.dispatch_consent_scope = Some("lgpd.audit.read".to_string());
    app.usf.agi.containment_reason = "Motivo válido porém tau=MISSING".to_string();

    // 5a. agi-dispatch-action bloqueado com tau=MISSING
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('t')));
    let dispatch_view = render_frame(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(dispatch_view.contains("agi-dispatch-action"));
    assert!(dispatch_view.contains("BLOQUEIO FAIL-CLOSED"));
    assert!(dispatch_view.contains("REJECTED_INDETERMINATE"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));

    // 5b. agi-containment-control bloqueado quando tau != VERIFIED (mesmo com motivo preenchido)
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('z')));
    let containment_view = render_frame(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(containment_view.contains("agi-containment-control"));
    assert!(containment_view.contains("BLOQUEIO FAIL-CLOSED"));
    assert!(containment_view.contains("ACK != STOPPED"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('c')));
    assert!(app.pending_confirm.is_none());
    assert_eq!(app.usf.agi.containment_executions, 0);
    assert!(app
        .notice_text()
        .is_some_and(|n| n.contains("BLOCKED_TAU_NOT_VERIFIED")));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));

    // 5c. agi-model-promotion bloqueado quando tau != VERIFIED
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('p')));
    let promo_view = render_frame(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(promo_view.contains("agi-model-promotion"));
    assert!(promo_view.contains("Etapa 1/2"));
    assert!(promo_view.contains("BLOCKED_TAU_NOT_VERIFIED"));
    assert!(promo_view.contains("autorizado=NÃO"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));

    // 5d. agi-evidence-inspector exibe C2PA/Rekor, Ed25519 + ML-DSA-65 e DPG S1
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    let evidence_view = render_frame(180, 38, &mut app, &infer, &data, Locale::PtBr);
    assert!(evidence_view.contains("agi-evidence-inspector"));
    assert!(evidence_view.contains("Ed25519 + ML-DSA-65"));
    assert!(evidence_view.contains("C2PA / Rekor"));
    assert!(evidence_view.contains("DPG · S1 REJECTED_UNGROUNDED: 1"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));

    // 6. ACK != STOPPED garantido mesmo em AckReceivedNotStopped
    app.usf.agi.worker_suspension_state = WorkerSuspensionState::AckReceivedNotStopped;
    assert!(!app.usf.agi.worker_suspension_state.is_stopped());
}
