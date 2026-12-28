//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e Integração E2E
//! para o Bloco F9 completo (`20 -> 25/25` laboratórios): `LAB-05` (Game Engine),
//! `LAB-08` (Browser), `LAB-16` (Window Manager), `LAB-17` (GUI Toolkit) e
//! `LAB-19` (IDE Workbench).

use std::collections::{BTreeMap, BTreeSet};

use arkhe_usf::ac_matrix_telemetry::{
    emit_live_ac_matrix_telemetry, evaluate_telemetry_snapshot, TelemetryFreshnessStatus,
    DEFAULT_TELEMETRY_MAX_AGE_SECONDS, ORIGINAL_RC4_SOURCE_127ED848_STATUS, USF_AUTHORITY_NOTICE,
    USF_FREEZE_GATE_STATUS, USF_POLICY_AUTHORITY_REF,
};
use arkhe_usf::canonical::{canonical_struct_digest, parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    validate_lab_domain, CanonicalizationMode, EpistemicClaim, EventEnvelope, EvidenceVerdict,
    ExecutionContract, ExecutionScope, FhsMountPolicy, LifecycleRecord, LifecycleState,
    NetworkEgress, Plane, PortContract, PortDirection, ResourceBudget, TrustZone,
    UniversalComponentContract, UsfError, SCHEMA_EVENT_V1, SCHEMA_PC_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
    PolicyVerdict,
};
use arkhe_usf::lab06_compiler::Lab06ExprCompiler;
use arkhe_usf::labs_f9::{
    validate_f9_catalog, validate_safe_url, BrowserConfig, BrowserDomReceipt, CollisionPair,
    EntitySpec, GameEngineConfig, GameEngineReceipt, GuiEvent, GuiToolkitConfig, GuiToolkitReceipt,
    IdeBufferSpec, IdeDiagnosticSeverity, IdeWorkbenchConfig, IdeWorkbenchReceipt, Lab05GameEngine,
    Lab08Browser, Lab16WindowManager, Lab17GuiToolkit, Lab19IdeWorkbench, WidgetKind, WidgetSpec,
    WindowManagerConfig, WindowManagerReceipt, WindowRect, WindowSpec, MAX_IDE_BUFFERS,
};
use arkhe_usf::orchestrator::{BuildOrchestrator, PortLink};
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
        event_id: format!("evt-f9a-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-f9a-labs".to_string(),
        producer_identity: "usf.f9a.runner".to_string(),
        occurred_at_utc: "2026-12-27T16:00:00Z".to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn issue_f9a_ec(
    broker: &mut ExecutionBroker,
    policy: &mut PolicyEngine,
    ucc: &UniversalComponentContract,
    fhs_policy: FhsMountPolicy,
    idem_key: &str,
) -> (ExecutionContract, LifecycleRecord) {
    policy.add_rule(PolicyRule {
        identity: "usf-f9a-runner".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-f9a-runner".to_string(),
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

// ============================================================================
// 1. LAB-05 (Game Engine): fixed timestep, colisões AABB, replay e limites
// ============================================================================
#[test]
fn lab05_game_engine_fixed_timestep_and_bounds_fail_closed() {
    validate_lab_domain(Lab05GameEngine::LAB_ID, "Game Engine").unwrap();

    let cfg = GameEngineConfig {
        fixed_dt_ms: 10,
        max_ticks: 8,
        max_entities: 4,
        max_assets: 2,
        world_min_x: 0,
        world_max_x: 1_000,
        world_min_y: 0,
        world_max_y: 1_000,
    };
    let mut engine = Lab05GameEngine::new(cfg).unwrap();
    let mut replay = Lab05GameEngine::new(cfg).unwrap();

    let sprite_digest = sha256_digest(b"sprite-player-v1");
    engine
        .register_asset("sprite.player", &sprite_digest)
        .unwrap();
    replay
        .register_asset("sprite.player", &sprite_digest)
        .unwrap();

    let player = EntitySpec {
        entity_id: "ent-a".to_string(),
        x: 100,
        y: 100,
        vx: 5,
        vy: 0,
        width: 40,
        height: 40,
        asset_id: Some("sprite.player".to_string()),
    };
    let wall = EntitySpec {
        entity_id: "ent-b".to_string(),
        x: 200,
        y: 100,
        vx: 0,
        vy: 0,
        width: 40,
        height: 40,
        asset_id: None,
    };
    engine.spawn_entity(player.clone()).unwrap();
    engine.spawn_entity(wall.clone()).unwrap();
    replay.spawn_entity(player).unwrap();
    replay.spawn_entity(wall).unwrap();

    // Positivo 1: após 2 ticks (dx = 5 * 10 = 50 por tick -> x = 200), ent-a colide com ent-b
    let collisions = engine.step_ticks(2).unwrap().to_vec();
    assert_eq!(engine.ticks_executed(), 2);
    assert_eq!(engine.entity("ent-a").unwrap().x, 200);
    assert_eq!(
        collisions,
        vec![CollisionPair {
            entity_a: "ent-a".to_string(),
            entity_b: "ent-b".to_string(),
        }]
    );

    // Positivo 2: determinismo absoluto de replay (state_digest idêntico)
    replay.step_ticks(2).unwrap();
    let mut store = ArtifactStore::new();
    let (receipt_a, ac_a, evc_a) = engine
        .snapshot_to_store(&mut store, "art-lab05-run-a", "2026-12-27T16:00:01Z")
        .unwrap();
    let (receipt_b, _, _) = replay
        .snapshot_to_store(&mut store, "art-lab05-run-b", "2026-12-27T16:00:01Z")
        .unwrap();
    assert_eq!(receipt_a.state_digest, receipt_b.state_digest);
    assert_eq!(evc_a.verdict, EvidenceVerdict::Pass);
    assert_eq!(evc_a.subject_artifact_digest, ac_a.content_digest);
    let stored = store.get(&ac_a.content_digest).unwrap();
    let parsed: GameEngineReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt_a);

    // Adversarial 1: digest de asset inválido rejeitado fail-closed
    assert!(matches!(
        engine.register_asset("sprite.bad", "md5:1234"),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 2: entidade referenciando asset inexistente -> ArtifactNotFound
    assert!(matches!(
        engine.spawn_entity(EntitySpec {
            entity_id: "ent-missing-asset".to_string(),
            x: 10,
            y: 10,
            vx: 0,
            vy: 0,
            width: 10,
            height: 10,
            asset_id: Some("sprite.inexistente".to_string()),
        }),
        Err(UsfError::ArtifactNotFound { .. })
    ));

    // Adversarial 3: entidade fora dos limites do mundo -> PolicyDenied
    assert!(matches!(
        engine.spawn_entity(EntitySpec {
            entity_id: "ent-oob".to_string(),
            x: 990,
            y: 10,
            vx: 0,
            vy: 0,
            width: 20,
            height: 20,
            asset_id: None,
        }),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 4: excesso de orçamento de ticks -> PolicyDenied (sem mutar estado)
    assert!(matches!(
        engine.step_ticks(7),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert_eq!(engine.ticks_executed(), 2);

    // Adversarial 5: steps == 0 -> SchemaValidation
    assert!(matches!(
        engine.step_ticks(0),
        Err(UsfError::SchemaValidation { .. })
    ));
}

// ============================================================================
// 2. LAB-16 (Window Manager): z-order, hit-test e isolamento por owner_lab_id
// ============================================================================
#[test]
fn lab16_window_manager_zorder_focus_and_isolation_fail_closed() {
    validate_lab_domain(Lab16WindowManager::LAB_ID, "Window Manager").unwrap();

    let cfg = WindowManagerConfig {
        screen_width: 1_280,
        screen_height: 720,
        max_windows: 4,
        max_title_bytes: 64,
    };
    let mut wm = Lab16WindowManager::new(cfg).unwrap();

    wm.open_window(WindowSpec {
        window_id: "win-editor".to_string(),
        owner_lab_id: "LAB-18".to_string(),
        title: "Editor".to_string(),
        rect: WindowRect {
            x: 100,
            y: 100,
            width: 400,
            height: 300,
        },
        always_on_top: false,
    })
    .unwrap();
    wm.open_window(WindowSpec {
        window_id: "win-game".to_string(),
        owner_lab_id: "LAB-05".to_string(),
        title: "Cena".to_string(),
        rect: WindowRect {
            x: 200,
            y: 150,
            width: 400,
            height: 300,
        },
        always_on_top: false,
    })
    .unwrap();

    // Positivo 1: hit-test respeita topo do z-order e troca após focus_window do proprietário
    assert_eq!(wm.focused_window(), Some("win-game"));
    assert_eq!(wm.hit_test(250, 200), Some("win-game"));
    wm.focus_window("win-editor", "LAB-18").unwrap();
    assert_eq!(wm.focused_window(), Some("win-editor"));
    assert_eq!(wm.hit_test(250, 200), Some("win-editor"));
    assert_eq!(wm.z_order(), &["win-game", "win-editor"]);

    // Adversarial 1: isolamento de janela — outro laboratório não pode focar, mover ou fechar
    assert!(matches!(
        wm.focus_window("win-editor", "LAB-05"),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        wm.set_window_rect(
            "win-editor",
            "LAB-05",
            WindowRect {
                x: 0,
                y: 0,
                width: 200,
                height: 200,
            }
        ),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        wm.close_window("win-editor", "LAB-05"),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 2: overlay always_on_top (clickjacking/spoofing) negado fail-closed
    assert!(matches!(
        wm.open_window(WindowSpec {
            window_id: "win-spoof".to_string(),
            owner_lab_id: "LAB-05".to_string(),
            title: "Alerta Falso".to_string(),
            rect: WindowRect {
                x: 0,
                y: 0,
                width: 300,
                height: 200,
            },
            always_on_top: true,
        }),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 3: janela fora dos limites do viewport -> PolicyDenied
    assert!(matches!(
        wm.set_window_rect(
            "win-editor",
            "LAB-18",
            WindowRect {
                x: 1_200,
                y: 100,
                width: 200,
                height: 100,
            }
        ),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Fechamento autorizado recompõe foco para janela restante no topo do z-order
    wm.close_window("win-editor", "LAB-18").unwrap();
    assert_eq!(wm.focused_window(), Some("win-game"));

    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = wm
        .snapshot_to_store(&mut store, "art-lab16-wm", "2026-12-27T16:00:02Z")
        .unwrap();
    assert!(receipt.isolation_enforced);
    assert_eq!(receipt.window_count, 1);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: WindowManagerReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);
}

// ============================================================================
// 3. LAB-17 (GUI Toolkit): árvore retida, layout determinístico e invariante P7
// ============================================================================
#[test]
fn lab17_gui_toolkit_layout_events_and_no_authority_fail_closed() {
    validate_lab_domain(Lab17GuiToolkit::LAB_ID, "GUI Toolkit").unwrap();

    let cfg = GuiToolkitConfig {
        viewport_width: 800,
        viewport_height: 600,
        max_widgets: 8,
        max_tree_depth: 3,
        max_events_per_frame: 4,
        max_label_bytes: 32,
    };
    let mut gui = Lab17GuiToolkit::new(cfg).unwrap();

    gui.add_widget(WidgetSpec {
        widget_id: "root-panel".to_string(),
        parent_id: None,
        kind: WidgetKind::Container,
        label: "Painel Principal".to_string(),
        width: 400,
        height: 300,
        padding: 10,
    })
    .unwrap();
    gui.add_widget(WidgetSpec {
        widget_id: "btn-run".to_string(),
        parent_id: Some("root-panel".to_string()),
        kind: WidgetKind::Button,
        label: "Executar".to_string(),
        width: 120,
        height: 40,
        padding: 0,
    })
    .unwrap();
    gui.add_widget(WidgetSpec {
        widget_id: "txt-cmd".to_string(),
        parent_id: Some("root-panel".to_string()),
        kind: WidgetKind::TextInput,
        label: "Comando".to_string(),
        width: 200,
        height: 30,
        padding: 0,
    })
    .unwrap();

    // Positivo 1: layout determinístico respeita padding e pilha vertical
    let (boxes, max_depth) = gui.compute_layout().unwrap();
    assert_eq!(max_depth, 2);
    assert_eq!(boxes.len(), 3);
    assert_eq!((boxes[1].x, boxes[1].y), (10, 10));
    assert_eq!((boxes[2].x, boxes[2].y), (10, 60));

    // Positivo 2: despacho de eventos Click e KeyInput
    gui.dispatch_event(GuiEvent::Click {
        widget_id: "btn-run".to_string(),
    })
    .unwrap();
    gui.dispatch_event(GuiEvent::KeyInput {
        widget_id: "txt-cmd".to_string(),
        text: "status".to_string(),
    })
    .unwrap();
    assert_eq!(gui.click_count("btn-run"), 1);
    assert_eq!(gui.text_buffer("txt-cmd"), Some("status"));

    // Adversarial 1: invariante P7 — UI nunca pode aprovar política ou declarar evidência VERIFIED
    assert!(matches!(
        gui.dispatch_event(GuiEvent::PrivilegedActionAttempt {
            requested_action: "evidence.promote_verified".to_string(),
        }),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 2: profundidade acima de max_tree_depth -> PolicyDenied
    gui.add_widget(WidgetSpec {
        widget_id: "lvl2-box".to_string(),
        parent_id: Some("root-panel".to_string()),
        kind: WidgetKind::Container,
        label: "Sub".to_string(),
        width: 100,
        height: 50,
        padding: 4,
    })
    .unwrap();
    gui.add_widget(WidgetSpec {
        widget_id: "lvl3-box".to_string(),
        parent_id: Some("lvl2-box".to_string()),
        kind: WidgetKind::Container,
        label: "SubSub".to_string(),
        width: 50,
        height: 30,
        padding: 2,
    })
    .unwrap();
    assert!(matches!(
        gui.add_widget(WidgetSpec {
            widget_id: "lvl4-too-deep".to_string(),
            parent_id: Some("lvl3-box".to_string()),
            kind: WidgetKind::Label,
            label: "Deep".to_string(),
            width: 20,
            height: 10,
            padding: 0,
        }),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 3: caracteres de controle em KeyInput -> SchemaValidation
    assert!(matches!(
        gui.dispatch_event(GuiEvent::KeyInput {
            widget_id: "txt-cmd".to_string(),
            text: "bad\0input".to_string(),
        }),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Persistência no ArtifactStore + confirmação de ui_security_authority == false
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = gui
        .snapshot_to_store(&mut store, "art-lab17-gui", "2026-12-27T16:00:03Z")
        .unwrap();
    assert!(!receipt.ui_security_authority);
    assert_eq!(receipt.events_processed, 2);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: GuiToolkitReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);
}

// ============================================================================
// 4. E2E Bloco F9a: orquestração dos 3 laboratórios (20 -> 23/25) via ExecutionBroker
// ============================================================================
#[test]
fn e2e_f9a_three_labs_orchestrated_via_execution_broker() {
    let mut store = ArtifactStore::new();
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker-f9a-e2e", "usf-f9a-e2e-broker-secret");

    let bin_05 = store
        .store_payload(
            "bin-lab05",
            b"usf-lab05-game-engine-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab05GameEngine::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();
    let bin_16 = store
        .store_payload(
            "bin-lab16",
            b"usf-lab16-window-manager-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab16WindowManager::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();
    let bin_17 = store
        .store_payload(
            "bin-lab17",
            b"usf-lab17-gui-toolkit-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab17GuiToolkit::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();

    let ucc_05 = Lab05GameEngine::ucc(bin_05.content_digest);
    let ucc_16 = Lab16WindowManager::ucc(bin_16.content_digest);
    let ucc_17 = Lab17GuiToolkit::ucc(bin_17.content_digest);

    let manifests = vec![
        Lab05GameEngine::manifest(canonical_struct_digest(&ucc_05).unwrap()),
        Lab16WindowManager::manifest(canonical_struct_digest(&ucc_16).unwrap()),
        Lab17GuiToolkit::manifest(canonical_struct_digest(&ucc_17).unwrap()),
    ];
    let components = vec![ucc_05.clone(), ucc_16.clone(), ucc_17.clone()];

    // 1. BuildOrchestrator impõe ordem topológica: LAB-17 (dependência H) antes de LAB-05 e LAB-16
    let plan = BuildOrchestrator::new()
        .plan_build(&manifests, &components, &[], &BTreeMap::new(), &[])
        .unwrap();
    assert_eq!(plan.build_order, vec!["LAB-17", "LAB-05", "LAB-16"]);

    // 2. Executar LAB-17 (GUI Toolkit) via ExecutionBroker
    let (ec_17, lc_17) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_17,
        Lab17GuiToolkit::fhs_mount_policy(),
        "idem-f9a-e2e-lab17-01",
    );
    let out_17 = invoke_component_guarded(
        &mut broker,
        Some(&ec_17),
        &lc_17,
        &sample_event("idem-f9a-e2e-lab17-01", &sha256_digest(b"gui-e2e"), 1),
        || {
            let mut gui = Lab17GuiToolkit::new(GuiToolkitConfig::default())?;
            gui.add_widget(WidgetSpec {
                widget_id: "root".to_string(),
                parent_id: None,
                kind: WidgetKind::Container,
                label: "Root".to_string(),
                width: 640,
                height: 480,
                padding: 8,
            })?;
            let (rec, ac, evc) =
                gui.snapshot_to_store(&mut store, "art-e2e-lab17", "2026-12-27T16:00:01Z")?;
            assert!(!rec.ui_security_authority);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_17.output_bytes).unwrap())
        .is_ok());

    // 3. Executar LAB-16 (Window Manager) via ExecutionBroker
    let (ec_16, lc_16) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_16,
        Lab16WindowManager::fhs_mount_policy(),
        "idem-f9a-e2e-lab16-01",
    );
    let out_16 = invoke_component_guarded(
        &mut broker,
        Some(&ec_16),
        &lc_16,
        &sample_event("idem-f9a-e2e-lab16-01", &sha256_digest(b"wm-e2e"), 1),
        || {
            let mut wm = Lab16WindowManager::new(WindowManagerConfig::default())?;
            wm.open_window(WindowSpec {
                window_id: "win-main".to_string(),
                owner_lab_id: "LAB-05".to_string(),
                title: "Viewport".to_string(),
                rect: WindowRect {
                    x: 0,
                    y: 0,
                    width: 640,
                    height: 480,
                },
                always_on_top: false,
            })?;
            let (rec, ac, evc) =
                wm.snapshot_to_store(&mut store, "art-e2e-lab16", "2026-12-27T16:00:02Z")?;
            assert!(rec.isolation_enforced);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_16.output_bytes).unwrap())
        .is_ok());

    // 4. Executar LAB-05 (Game Engine) via ExecutionBroker
    let (ec_05, lc_05) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_05,
        Lab05GameEngine::fhs_mount_policy(),
        "idem-f9a-e2e-lab05-01",
    );
    let out_05 = invoke_component_guarded(
        &mut broker,
        Some(&ec_05),
        &lc_05,
        &sample_event("idem-f9a-e2e-lab05-01", &sha256_digest(b"game-e2e"), 1),
        || {
            let mut engine = Lab05GameEngine::new(GameEngineConfig::default())?;
            engine.spawn_entity(EntitySpec {
                entity_id: "hero".to_string(),
                x: 0,
                y: 0,
                vx: 1,
                vy: 0,
                width: 32,
                height: 32,
                asset_id: None,
            })?;
            engine.step_ticks(3)?;
            let (rec, ac, evc) =
                engine.snapshot_to_store(&mut store, "art-e2e-lab05", "2026-12-27T16:00:03Z")?;
            assert_eq!(rec.ticks_executed, 3);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_05.output_bytes).unwrap())
        .is_ok());

    // 5. Rejeição fail-closed de campos desconhecidos em todos os recibos fechados do Bloco F9a
    assert!(parse_closed_json::<GameEngineReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<WindowManagerReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<GuiToolkitReceipt>(br#"{"extra_field":true}"#).is_err());

    // 6. Confirma 3 laboratórios distintos no Bloco F9a (20 -> 23/25 laboratórios verificados)
    let lab_ids: BTreeSet<&str> = manifests.iter().map(|m| m.lab_id.as_str()).collect();
    assert_eq!(lab_ids.len(), 3);
}

// ============================================================================
// 5. LAB-08 (Browser): parser HTML/CSS restrito, DOM/layout e URL fail-closed
// ============================================================================
#[test]
fn lab08_browser_restricted_dom_layout_and_url_scheme_fail_closed() {
    let cfg = BrowserConfig {
        max_dom_depth: 4,
        max_nodes: 16,
        max_input_bytes: 4_096,
        viewport_width: 800,
        viewport_height: 600,
    };
    let mut browser = Lab08Browser::new(cfg).unwrap();

    // Positivo: documento válido com HTTPS e link relativo + CSS restrito
    let html = r#"<main><header><h1>Arkhe USF</h1></header><nav><a href="https://arkhe.local/docs">Docs</a><a href="/status">Status</a></nav></main>"#;
    let css = "main { width: 760px; } header { height: 48px; }";
    let (dom, layout) = browser.parse_and_layout(html, css).unwrap();
    assert_eq!(dom.tag, "main");
    assert_eq!(browser.node_count, 6);
    assert_eq!(browser.max_observed_depth, 3);
    assert_eq!(layout.len(), 6);
    assert_eq!(layout[0].width, 760);

    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = browser
        .snapshot_to_store(&mut store, "art-lab08-dom", "2026-12-27T16:01:00Z")
        .unwrap();
    assert_eq!(receipt.node_count, 6);
    assert_eq!(receipt.css_rules_applied, 2);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: BrowserDomReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Adversarial 1: profundidade excessiva (> max_dom_depth = 4) -> fail-closed
    let deep_html = "<div><div><div><div><div>profundo</div></div></div></div></div>";
    assert!(matches!(
        browser.parse_and_layout(deep_html, ""),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // Adversarial 2: tags malformadas / divergentes / não fechadas -> fail-closed
    assert!(matches!(
        browser.parse_and_layout("<div><span>mismatched</div></span>", ""),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        browser.parse_and_layout("<div><p>sem-fechamento</div>", ""),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Adversarial 3: esquemas de URL não autorizados, protocol-relative (//), evasão com espaços e controle -> fail-closed
    for bad_url in [
        "javascript:alert(1)",
        "  JaVaScRiPt:alert(1)",
        "java script:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "blob:https://example.org/id",
        "//evil.example/payload",
        "https://arkhe.local/\x00evil",
        "\r\nhttps://arkhe.local/crlf",
    ] {
        assert!(
            matches!(
                validate_safe_url(bad_url),
                Err(UsfError::PolicyDenied { .. })
            ),
            "URL insegura '{bad_url}' deveria falhar closed com PolicyDenied"
        );
        let doc = format!(r#"<div><a href="{bad_url}">xss</a></div>"#);
        assert!(matches!(
            browser.parse_and_layout(&doc, ""),
            Err(UsfError::PolicyDenied { .. })
        ));
    }
    assert!(matches!(
        browser.parse_and_layout(r#"<div><img src="file:///etc/passwd" /></div>"#, ""),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 4: tags inseguras (<script>, <iframe>), handlers inline (on*) e construções CSS inseguras -> PolicyDenied
    assert!(matches!(
        browser.parse_and_layout("<div><script>alert(1)</script></div>", ""),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_and_layout(r#"<div><iframe href="https://a.local"></iframe></div>"#, ""),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_and_layout(r#"<div onclick="x()">oi</div>"#, ""),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_and_layout("<div>ok</div>", "@import 'evil.css';"),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_and_layout("<div>ok</div>", "div { width: url(http://evil); }"),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_and_layout("<div>ok</div>", "div { width: expression(1+1); }"),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 5: múltiplos elementos raiz, estouro de nós e schema fechado em BrowserConfig
    assert!(matches!(
        browser.parse_and_layout("<div><p>ok</p></div><div>extra</div>", ""),
        Err(UsfError::SchemaValidation { .. })
    ));
    let mut tight_browser = Lab08Browser::new(BrowserConfig {
        max_dom_depth: 4,
        max_nodes: 3,
        max_input_bytes: 512,
        viewport_width: 800,
        viewport_height: 600,
    })
    .unwrap();
    assert!(matches!(
        tight_browser.parse_and_layout("<div><p>1</p><p>2</p><p>3</p></div>", ""),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));
    assert!(parse_closed_json::<BrowserConfig>(
        br#"{"max_dom_depth":4,"max_nodes":10,"max_input_bytes":100,"viewport_width":800,"viewport_height":600,"extra":true}"#
    )
    .is_err());
}

// ============================================================================
// 6. LAB-19 (IDE Workbench P7): portas PC + SettingsIntent fail-closed (USF-I15 / TH-12)
// ============================================================================
#[test]
fn lab19_ide_workbench_pc_ports_and_settings_intent_usf_i15_fail_closed() {
    let mut ide = Lab19IdeWorkbench::new(IdeWorkbenchConfig::default()).unwrap();
    let compiler_ucc = Lab06ExprCompiler::ucc(sha256_digest(b"lab06-compiler-bin"));
    let compiler_out_port = &compiler_ucc.ports[0];

    // Positivo 1: compilação determinística conectada via porta PC explícita
    let ok_report = ide
        .compile_via_compiler_port("let x = 20; return x + 22;", compiler_out_port, true)
        .unwrap();
    assert!(ok_report.compiled_ok);
    assert!(ok_report.bytecode_digest.is_some());
    assert_eq!(
        ok_report.diagnostics[0].severity,
        IdeDiagnosticSeverity::Info
    );

    // Positivo 2: erro de sintaxe gera diagnóstico estruturado determinístico
    let err_report = ide
        .compile_via_compiler_port("let x = ;", compiler_out_port, true)
        .unwrap();
    assert!(!err_report.compiled_ok);
    assert!(err_report.bytecode_digest.is_none());
    assert_eq!(
        err_report.diagnostics[0].severity,
        IdeDiagnosticSeverity::Error
    );

    // Adversarial 1: porta PC incompatível ou sem permissão de política -> fail-closed
    let incompatible_port = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "wrong_port".to_string(),
        direction: PortDirection::Out,
        port_type: "usf.unknown.v1".to_string(),
        schema_ref: sha256_digest(b"wrong"),
        version_range: "^0.1.0".to_string(),
        transport_binding: None,
    };
    assert!(matches!(
        ide.compile_via_compiler_port("return 1;", &incompatible_port, true),
        Err(UsfError::PortIncompatible { .. })
    ));
    assert!(matches!(
        ide.compile_via_compiler_port("return 1;", compiler_out_port, false),
        Err(UsfError::PortIncompatible { .. })
    ));

    // Adversarial 2: mutação direta de configuração sem SettingsIntent -> fail-closed (USF-I15 / TH-12)
    assert!(matches!(
        ide.attempt_direct_setting_mutation("editor.tab_size", "2"),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 3: aplicar SettingsIntent sem PolicyDecision (None) -> fail-closed (USF-I15 / TH-12)
    let mut policy = PolicyEngine::new();
    let intent = ide
        .propose_setting_change("dev-p7-user", "editor.tab_size", "4", ExecutionScope::Lab)
        .unwrap();
    assert!(matches!(
        ide.apply_setting_change(&mut policy, &intent, None),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(ide.applied_settings.is_empty());

    // Adversarial 4: PolicyDecision DENY (sem regra) -> fail-closed
    let deny_dec = policy.submit_settings_intent(&intent).unwrap();
    assert_eq!(deny_dec.verdict, PolicyVerdict::Deny);
    assert!(matches!(
        ide.apply_setting_change(&mut policy, &intent, Some(&deny_dec)),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(ide.applied_settings.is_empty());

    // Positivo 3: SettingsIntent aprovado pelo PolicyEngine -> mutação aplicada e auditada
    policy.add_rule(PolicyRule {
        identity: "dev-p7-user".to_string(),
        lab_id: "LAB-01".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ["settings.write:editor.tab_size".to_string()]
            .into_iter()
            .collect(),
        allowed_ports: BTreeSet::new(),
    });
    let allow_dec = policy.submit_settings_intent(&intent).unwrap();
    assert_eq!(allow_dec.verdict, PolicyVerdict::Allow);
    ide.apply_setting_change(&mut policy, &intent, Some(&allow_dec))
        .unwrap();
    assert_eq!(
        ide.applied_settings
            .get("editor.tab_size")
            .map(String::as_str),
        Some("4")
    );
    assert_eq!(policy.get_setting("editor.tab_size"), Some("4"));

    // Persistência + EVC PASS + ciclo de vida de buffers + compilação via porta PC (PORT_TYPE_BYTECODE_V1)
    let mut store = ArtifactStore::new();
    ide.open_buffer(IdeBufferSpec {
        path: "src/main.expr".to_string(),
        content: "let a = 10; return a * 4;".to_string(),
    })
    .unwrap();
    assert_eq!(
        ide.buffer_content("src/main.expr"),
        Some("let a = 10; return a * 4;")
    );
    ide.update_buffer(
        "src/main.expr",
        "let x = 20; let y = 2; return x * y + 2;".to_string(),
    )
    .unwrap();
    let buf_report = ide
        .compile_buffer_via_compiler_port(
            "src/main.expr",
            compiler_out_port,
            true,
            &mut store,
            "art-lab19-buf-bc",
            "2026-12-27T16:03:00Z",
        )
        .unwrap();
    assert!(buf_report.compiled_ok);
    let bc_digest = buf_report.bytecode_digest.as_ref().unwrap();
    assert_eq!(
        ide.compiled_buffers
            .get("src/main.expr")
            .map(String::as_str),
        Some(bc_digest.as_str())
    );
    assert!(store.get(bc_digest).is_ok());

    // Adversarial 5: path traversal, caminho absoluto, caracteres de controle e sobrescrita de segurança (USF-SEC-I02)
    assert!(matches!(
        ide.open_buffer(IdeBufferSpec {
            path: "../etc/passwd".to_string(),
            content: "return 1;".to_string(),
        }),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        ide.open_buffer(IdeBufferSpec {
            path: "/abs/path.expr".to_string(),
            content: "return 1;".to_string(),
        }),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        ide.open_buffer(IdeBufferSpec {
            path: "ctrl.expr".to_string(),
            content: "return \x001;".to_string(),
        }),
        Err(UsfError::SchemaValidation { .. })
    ));
    let mut small_ide = Lab19IdeWorkbench::new(IdeWorkbenchConfig {
        max_source_bytes: 32,
        max_diagnostics: 8,
        trust_zone: TrustZone::Z2,
    })
    .unwrap();
    assert!(matches!(
        small_ide.open_buffer(IdeBufferSpec {
            path: "big.expr".to_string(),
            content: "a".repeat(33),
        }),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));
    for idx in 0..MAX_IDE_BUFFERS {
        small_ide
            .open_buffer(IdeBufferSpec {
                path: format!("f{idx}.expr"),
                content: "return 1;".to_string(),
            })
            .unwrap();
    }
    assert!(matches!(
        small_ide.open_buffer(IdeBufferSpec {
            path: "overflow.expr".to_string(),
            content: "return 1;".to_string(),
        }),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));
    let sec_override = ide
        .propose_setting_change(
            "dev-p7-user",
            "security.baseline.sec-boot-001",
            "bypass",
            ExecutionScope::Lab,
        )
        .unwrap();
    assert!(matches!(
        ide.apply_setting_change(&mut policy, &sec_override, None),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(parse_closed_json::<IdeWorkbenchConfig>(
        br#"{"max_source_bytes":64,"max_diagnostics":4,"trust_zone":"Z2","extra":true}"#
    )
    .is_err());
    assert!(
        parse_closed_json::<IdeBufferSpec>(br#"{"path":"a.expr","content":"1","extra":true}"#)
            .is_err()
    );

    let (receipt, ac, evc) = ide
        .snapshot_to_store(&mut store, "art-lab19-ide", "2026-12-27T16:04:00Z")
        .unwrap();
    assert_eq!(receipt.plane, Plane::P7);
    assert!(receipt.settings_intent_enforced);
    assert_eq!(receipt.applied_settings_count, 1);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: IdeWorkbenchReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);
}
// ============================================================================
// 7. E2E Bloco F9 completo: orquestração dos 5 laboratórios (20 -> 25/25) + Telemetria Viva AC-01..AC-16
// ============================================================================
#[test]
fn e2e_f9_five_labs_orchestrated_via_execution_broker() {
    validate_f9_catalog().unwrap();

    let mut store = ArtifactStore::new();
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker-f9-e2e", "usf-f9-e2e-broker-secret");

    let bin_05 = store
        .store_payload(
            "bin-lab05",
            b"usf-lab05-game-engine-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab05GameEngine::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();
    let bin_06 = store
        .store_payload(
            "bin-lab06",
            b"usf-lab06-compiler-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab06ExprCompiler::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();
    let bin_08 = store
        .store_payload(
            "bin-lab08",
            b"usf-lab08-browser-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab08Browser::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();
    let bin_16 = store
        .store_payload(
            "bin-lab16",
            b"usf-lab16-window-manager-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab16WindowManager::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();
    let bin_17 = store
        .store_payload(
            "bin-lab17",
            b"usf-lab17-gui-toolkit-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab17GuiToolkit::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();
    let bin_19 = store
        .store_payload(
            "bin-lab19",
            b"usf-lab19-ide-workbench-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab19IdeWorkbench::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T16:00:00Z",
        )
        .unwrap();

    let ucc_05 = Lab05GameEngine::ucc(bin_05.content_digest);
    let ucc_06 = Lab06ExprCompiler::ucc(bin_06.content_digest);
    let ucc_08 = Lab08Browser::ucc(bin_08.content_digest);
    let ucc_16 = Lab16WindowManager::ucc(bin_16.content_digest);
    let ucc_17 = Lab17GuiToolkit::ucc(bin_17.content_digest);
    let ucc_19 = Lab19IdeWorkbench::ucc(bin_19.content_digest);

    let manifests = vec![
        Lab05GameEngine::manifest(canonical_struct_digest(&ucc_05).unwrap()),
        Lab06ExprCompiler::manifest(canonical_struct_digest(&ucc_06).unwrap()),
        Lab08Browser::validated_manifest(canonical_struct_digest(&ucc_08).unwrap()).unwrap(),
        Lab16WindowManager::manifest(canonical_struct_digest(&ucc_16).unwrap()),
        Lab17GuiToolkit::manifest(canonical_struct_digest(&ucc_17).unwrap()),
        Lab19IdeWorkbench::validated_manifest(canonical_struct_digest(&ucc_19).unwrap()).unwrap(),
    ];
    for m in &manifests {
        assert!(!m.production_crypto_allowed);
        assert_eq!(
            m.fhs_mount_policy,
            FhsMountPolicy::strict_for_zone(TrustZone::Z2)
        );
    }
    let components = vec![
        ucc_05.clone(),
        ucc_06.clone(),
        ucc_08.clone(),
        ucc_16.clone(),
        ucc_17.clone(),
        ucc_19.clone(),
    ];
    let port_links = vec![PortLink {
        from_component: Lab06ExprCompiler::COMPONENT_ID.to_string(),
        from_port_id: "bytecode_out".to_string(),
        to_component: Lab19IdeWorkbench::COMPONENT_ID.to_string(),
        to_port_id: "compiler_bytecode_in".to_string(),
        policy_allowed: true,
    }];

    // 1. Validar manifestos, UCCs, dependência H (LAB-17 antes de LAB-05/LAB-16) e ligação PC (LAB-06 -> LAB-19)
    let plan = BuildOrchestrator::new()
        .plan_build(&manifests, &components, &[], &BTreeMap::new(), &port_links)
        .unwrap();
    let pos_17 = plan
        .build_order
        .iter()
        .position(|id| id == "LAB-17")
        .unwrap();
    let pos_05 = plan
        .build_order
        .iter()
        .position(|id| id == "LAB-05")
        .unwrap();
    let pos_16 = plan
        .build_order
        .iter()
        .position(|id| id == "LAB-16")
        .unwrap();
    assert!(pos_17 < pos_05 && pos_17 < pos_16);
    assert_eq!(plan.build_order.len(), 6);
    assert_eq!(plan.verified_links.len(), 1);

    // 2. Executar LAB-05 via ExecutionBroker
    let (ec_05, lc_05) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_05,
        Lab05GameEngine::fhs_mount_policy(),
        "idem-f9-e2e-lab05-01",
    );
    let out_05 = invoke_component_guarded(
        &mut broker,
        Some(&ec_05),
        &lc_05,
        &sample_event("idem-f9-e2e-lab05-01", &sha256_digest(b"game-e2e"), 1),
        || {
            let mut engine = Lab05GameEngine::new(GameEngineConfig::default())?;
            engine.spawn_entity(EntitySpec {
                entity_id: "hero".to_string(),
                x: 0,
                y: 0,
                vx: 1,
                vy: 0,
                width: 16,
                height: 16,
                asset_id: None,
            })?;
            engine.step_ticks(2)?;
            let (rec, ac, evc) =
                engine.snapshot_to_store(&mut store, "art-e2e-lab05", "2026-12-27T16:00:01Z")?;
            assert_eq!(rec.ticks_executed, 2);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_05.output_bytes).unwrap())
        .is_ok());

    // 3. Executar LAB-08 via ExecutionBroker
    let (ec_08, lc_08) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_08,
        Lab08Browser::fhs_mount_policy(),
        "idem-f9-e2e-lab08-01",
    );
    let out_08 = invoke_component_guarded(
        &mut broker,
        Some(&ec_08),
        &lc_08,
        &sample_event("idem-f9-e2e-lab08-01", &sha256_digest(b"browser-e2e"), 1),
        || {
            let mut browser = Lab08Browser::new(BrowserConfig::default())?;
            browser.parse_and_layout(
                r#"<section><a href="https://arkhe.local">Arkhe</a></section>"#,
                "section { width: 600px; }",
            )?;
            let (rec, ac, evc) =
                browser.snapshot_to_store(&mut store, "art-e2e-lab08", "2026-12-27T16:00:02Z")?;
            assert_eq!(rec.node_count, 2);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_08.output_bytes).unwrap())
        .is_ok());

    // 4. Executar LAB-16 via ExecutionBroker
    let (ec_16, lc_16) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_16,
        Lab16WindowManager::fhs_mount_policy(),
        "idem-f9-e2e-lab16-01",
    );
    let out_16 = invoke_component_guarded(
        &mut broker,
        Some(&ec_16),
        &lc_16,
        &sample_event("idem-f9-e2e-lab16-01", &sha256_digest(b"wm-e2e"), 1),
        || {
            let mut wm = Lab16WindowManager::new(WindowManagerConfig::default())?;
            wm.open_window(WindowSpec {
                window_id: "w-z2".to_string(),
                owner_lab_id: "LAB-08".to_string(),
                title: "Browser".to_string(),
                rect: WindowRect {
                    x: 0,
                    y: 0,
                    width: 400,
                    height: 300,
                },
                always_on_top: false,
            })?;
            let (rec, ac, evc) =
                wm.snapshot_to_store(&mut store, "art-e2e-lab16", "2026-12-27T16:00:03Z")?;
            assert!(rec.isolation_enforced);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_16.output_bytes).unwrap())
        .is_ok());

    // 5. Executar LAB-17 via ExecutionBroker
    let (ec_17, lc_17) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_17,
        Lab17GuiToolkit::fhs_mount_policy(),
        "idem-f9-e2e-lab17-01",
    );
    let out_17 = invoke_component_guarded(
        &mut broker,
        Some(&ec_17),
        &lc_17,
        &sample_event("idem-f9-e2e-lab17-01", &sha256_digest(b"gui-e2e"), 1),
        || {
            let mut gui = Lab17GuiToolkit::new(GuiToolkitConfig::default())?;
            gui.add_widget(WidgetSpec {
                widget_id: "root".to_string(),
                parent_id: None,
                kind: WidgetKind::Container,
                label: "Root".to_string(),
                width: 300,
                height: 100,
                padding: 8,
            })?;
            let (rec, ac, evc) =
                gui.snapshot_to_store(&mut store, "art-e2e-lab17", "2026-12-27T16:00:04Z")?;
            assert!(!rec.ui_security_authority);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_17.output_bytes).unwrap())
        .is_ok());

    // 6. Executar LAB-19 via ExecutionBroker (com SettingsIntent aprovado pelo PolicyEngine)
    policy.add_rule(PolicyRule {
        identity: "usf-f9-runner".to_string(),
        lab_id: "LAB-01".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ["settings.write:ide.theme".to_string()]
            .into_iter()
            .collect(),
        allowed_ports: BTreeSet::new(),
    });
    let (ec_19, lc_19) = issue_f9a_ec(
        &mut broker,
        &mut policy,
        &ucc_19,
        Lab19IdeWorkbench::fhs_mount_policy(),
        "idem-f9-e2e-lab19-01",
    );
    let out_19 = invoke_component_guarded(
        &mut broker,
        Some(&ec_19),
        &lc_19,
        &sample_event("idem-f9-e2e-lab19-01", &sha256_digest(b"ide-e2e"), 1),
        || {
            let mut ide = Lab19IdeWorkbench::new(IdeWorkbenchConfig::default())?;
            let report =
                ide.compile_via_compiler_port("let a = 7; return a * 6;", &ucc_06.ports[0], true)?;
            assert!(report.compiled_ok);
            let intent = ide.propose_setting_change(
                "usf-f9-runner",
                "ide.theme",
                "dark-high-contrast",
                ExecutionScope::Lab,
            )?;
            let dec = policy.submit_settings_intent(&intent)?;
            ide.apply_setting_change(&mut policy, &intent, Some(&dec))?;
            let (rec, ac, evc) =
                ide.snapshot_to_store(&mut store, "art-e2e-lab19", "2026-12-27T16:00:05Z")?;
            assert!(rec.settings_intent_enforced);
            assert_eq!(rec.applied_settings_count, 1);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_19.output_bytes).unwrap())
        .is_ok());

    // 7. Rejeição fail-closed de campos desconhecidos em todos os 5 recibos fechados do Bloco F9
    assert!(parse_closed_json::<GameEngineReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<BrowserDomReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<WindowManagerReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<GuiToolkitReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<IdeWorkbenchReceipt>(br#"{"extra_field":true}"#).is_err());

    // 8. Confirma os 5 laboratórios distintos do Bloco F9 (20/25 -> 25/25 laboratórios reais)
    let f9_ids: BTreeSet<&str> = [
        Lab05GameEngine::LAB_ID,
        Lab08Browser::LAB_ID,
        Lab16WindowManager::LAB_ID,
        Lab17GuiToolkit::LAB_ID,
        Lab19IdeWorkbench::LAB_ID,
    ]
    .into_iter()
    .collect();
    assert_eq!(f9_ids.len(), 5);

    // 9. Consumidor de telemetria viva UsfAcMatrixTelemetryV1: confirmar 25/25 labs verificados
    //    e zero estados DECLARED / NOT_RUN, preservando jcs_sha256 e portões normativos
    let snapshot =
        emit_live_ac_matrix_telemetry("2026-12-27T16:00:00Z", DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
            .expect("emissão viva da matriz AC-01..AC-16 deve fechar 25/25");
    assert_eq!(snapshot.passed_ac_count(), 16);
    assert_eq!(snapshot.implemented_lab_count(), 25);
    assert_eq!(snapshot.status, TelemetryFreshnessStatus::Verified);
    assert_eq!(snapshot.jcs_sha256, snapshot.compute_jcs_sha256().unwrap());
    assert_eq!(snapshot.normative_gates.freeze_gate, USF_FREEZE_GATE_STATUS);
    assert_eq!(
        snapshot.normative_gates.authority_notice,
        USF_AUTHORITY_NOTICE
    );
    assert_eq!(
        snapshot.normative_gates.policy_authority_ref,
        USF_POLICY_AUTHORITY_REF
    );
    assert_eq!(
        snapshot.normative_gates.original_rc4_source_127ed848,
        ORIGINAL_RC4_SOURCE_127ED848_STATUS
    );

    let declared_or_not_run = snapshot
        .labs
        .iter()
        .filter(|l| {
            !l.implemented
                || l.epistemic_claim == EpistemicClaim::Declared
                || l.verdict == EvidenceVerdict::NotRun
        })
        .count();
    assert_eq!(
        declared_or_not_run, 0,
        "matriz viva AC-01..AC-16 deve ter zero laboratórios em DECLARED/NOT_RUN"
    );

    let eval = evaluate_telemetry_snapshot(Some(&snapshot), "2026-12-27T16:01:00Z");
    assert_eq!(eval.status, TelemetryFreshnessStatus::Verified);
    assert!(eval
        .reason_pt_br
        .contains("25/25 laboratórios implementados"));
}
