//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e Integração E2E
//! para o Bloco F9 completo (`20 -> 25/25` laboratórios): `LAB-05` (Game Engine),
//! `LAB-08` (Browser), `LAB-16` (Window Manager), `LAB-17` (GUI Toolkit) e
//! `LAB-19` (IDE Workbench).

use std::any::TypeId;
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
    NetworkEgress, ResourceBudget, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_EVENT_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
    SettingsIntent,
};
use arkhe_usf::lab06_compiler::Lab06ExprCompiler;
use arkhe_usf::labs_f9::{
    validate_f9_catalog, BrowserConfig, BrowserDomReceipt, CollisionPair, EntitySpec,
    GameEngineConfig, GameEngineReceipt, GuiEvent, GuiToolkitConfig, GuiToolkitReceipt,
    IdeBufferSpec, IdeWorkbenchConfig, IdeWorkbenchReceipt, Lab05GameEngine, Lab08Browser,
    Lab16WindowManager, Lab17GuiToolkit, Lab19IdeWorkbench, WidgetKind, WidgetSpec,
    WindowManagerConfig, WindowManagerReceipt, WindowRect, WindowSpec,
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
// 5. E2E Bloco F9 completo: orquestração dos 5 laboratórios (20 -> 25/25) + Telemetria Viva AC-01..AC-16
//    (Testes unitários/adversariais individuais de LAB-08 e LAB-19 consolidados em
//     tests/adversarial_lab08.rs e tests/adversarial_lab19.rs sem duplicação.)
// ============================================================================
#[test]
fn e2e_f9_five_labs_orchestrated_via_execution_broker() {
    validate_f9_catalog().unwrap();
    // Garante paridade canônica única entre re-export de labs_f9 e módulos lab08_browser / lab19_ide
    assert_eq!(
        TypeId::of::<Lab08Browser>(),
        TypeId::of::<arkhe_usf::lab08_browser::Lab08Browser>()
    );
    assert_eq!(
        TypeId::of::<Lab19IdeWorkbench>(),
        TypeId::of::<arkhe_usf::lab19_ide::Lab19IdeWorkbench>()
    );
    assert_eq!(Lab19IdeWorkbench::COMPONENT_ID, "usf.lab19.ide-workbench");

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
        to_port_id: "bytecode_in".to_string(),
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
            let browser = Lab08Browser::new(BrowserConfig::default())?;
            let (rec, ac, evc) = browser.render_to_store(
                r#"<section><a href="https://arkhe.local">Arkhe</a></section>"#,
                "section { width: 600px; }",
                &mut store,
                "art-e2e-lab08",
                "2026-12-27T16:00:02Z",
            )?;
            assert_eq!(rec.node_count, 3);
            assert!(!rec.ui_security_authority);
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
            ide.open_buffer(IdeBufferSpec {
                path: "e2e.expr".to_string(),
                content: "let a = 7; return a * 6;".to_string(),
            })?;
            let report = ide.compile_buffer_via_lab06(
                "e2e.expr",
                &mut store,
                "art-e2e-lab19-bc",
                "2026-12-27T16:00:05Z",
            )?;
            assert!(report.instruction_count > 0);
            assert!(matches!(
                ide.attempt_direct_setting_mutation("ide.theme", "bypass"),
                Err(UsfError::PolicyDenied { .. })
            ));
            let intent = SettingsIntent {
                actor_identity: "usf-f9-runner".to_string(),
                setting_key: "ide.theme".to_string(),
                new_value: "dark-high-contrast".to_string(),
                trust_zone: TrustZone::Z2,
                scope: ExecutionScope::Lab,
            };
            let dec = policy.submit_settings_intent(&intent)?;
            ide.apply_setting_change(&mut policy, &intent, Some(&dec))?;
            let (rec, ac, evc) =
                ide.snapshot_to_store(&mut store, "art-e2e-lab19", "2026-12-27T16:00:05Z")?;
            assert!(!rec.ui_security_authority);
            assert_eq!(rec.approved_settings.len(), 1);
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
