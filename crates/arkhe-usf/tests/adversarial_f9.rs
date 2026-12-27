//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e Integração E2E
//! para o Bloco F9 (`20/25 -> 25/25` laboratórios reais): `LAB-05` (Game Engine),
//! `LAB-08` (Browser), `LAB-16` (Window Manager), `LAB-17` (GUI Toolkit) e
//! `LAB-19` (IDE Workbench `P7`).

use std::collections::{BTreeMap, BTreeSet};

use arkhe_usf::canonical::{canonical_struct_digest, parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    CanonicalizationMode, EventEnvelope, EvidenceVerdict, ExecutionContract, ExecutionScope,
    FhsMountPolicy, LifecycleRecord, LifecycleState, NetworkEgress, Plane, PortContract,
    PortDirection, ResourceBudget, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_EVENT_V1, SCHEMA_PC_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
    PolicyVerdict,
};
use arkhe_usf::lab06_compiler::Lab06ExprCompiler;
use arkhe_usf::labs_f9::{
    validate_f9_catalog, BrowserConfig, BrowserDomReceipt, GameEngineConfig, GameEngineReceipt,
    GameEntitySpec, GuiToolkitConfig, GuiToolkitReceipt, IdeDiagnosticSeverity, IdeWorkbenchConfig,
    IdeWorkbenchReceipt, Lab05GameEngine, Lab08Browser, Lab16WindowManager, Lab17GuiToolkit,
    Lab19IdeWorkbench, WidgetEvent, WidgetEventKind, WidgetKind, WidgetSpec, WindowManagerConfig,
    WindowManagerReceipt, WindowRect, WindowSpec,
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
        event_id: format!("evt-f9-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-f9-labs".to_string(),
        producer_identity: "usf.f9.runner".to_string(),
        occurred_at_utc: "2026-12-27T16:00:00Z".to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn issue_f9_ec(
    broker: &mut ExecutionBroker,
    policy: &mut PolicyEngine,
    ucc: &UniversalComponentContract,
    fhs_policy: FhsMountPolicy,
    idem_key: &str,
) -> (ExecutionContract, LifecycleRecord) {
    policy.add_rule(PolicyRule {
        identity: "usf-f9-runner".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-f9-runner".to_string(),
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
// 1. LAB-05 (Game Engine): fixed-timestep determinístico, AABB e fail-closed
// ============================================================================
#[test]
fn lab05_game_engine_fixed_timestep_aabb_and_fail_closed() {
    // Adversarial 1: dt_ms == 0 rejeitado fail-closed
    assert!(matches!(
        Lab05GameEngine::new(GameEngineConfig {
            dt_ms: 0,
            ..GameEngineConfig::default()
        }),
        Err(UsfError::SchemaValidation { .. })
    ));

    let cfg = GameEngineConfig {
        dt_ms: 10,
        max_ticks: 5,
        max_entities: 2,
        world_min_x: 0,
        world_max_x: 500,
        world_min_y: 0,
        world_max_y: 500,
    };
    let mut engine_a = Lab05GameEngine::new(cfg).unwrap();
    let mut engine_b = Lab05GameEngine::new(cfg).unwrap();

    let player = GameEntitySpec {
        entity_id: "ent-a".to_string(),
        x: 0,
        y: 100,
        vx: 5,
        vy: 0,
        width: 40,
        height: 40,
    };
    let obstacle = GameEntitySpec {
        entity_id: "ent-b".to_string(),
        x: 120,
        y: 100,
        vx: 0,
        vy: 0,
        width: 40,
        height: 40,
    };

    engine_a.spawn_entity(player.clone()).unwrap();
    engine_a.spawn_entity(obstacle.clone()).unwrap();
    engine_b.spawn_entity(player).unwrap();
    engine_b.spawn_entity(obstacle).unwrap();

    // Adversarial 2: excesso de entidades rejeitado fail-closed
    assert!(matches!(
        engine_a.spawn_entity(GameEntitySpec {
            entity_id: "ent-extra".to_string(),
            x: 200,
            y: 200,
            vx: 0,
            vy: 0,
            width: 10,
            height: 10,
        }),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // Positivo: 3 ticks com dt=10, vx=5 -> x = 50, 100, 150 (colisão AABB com ent-b [120..160] nos ticks 2 e 3)
    let collisions_a = engine_a.step(3).unwrap();
    let collisions_b = engine_b.step(3).unwrap();
    assert_eq!(collisions_a, collisions_b);
    assert_eq!(collisions_a.len(), 2);
    assert_eq!(collisions_a[0].tick, 2);
    assert_eq!(collisions_a[0].entity_a, "ent-a");
    assert_eq!(collisions_a[0].entity_b, "ent-b");

    // Persistência determinística + EVC PASS
    let mut store = ArtifactStore::new();
    let (rec_a, ac_a, evc_a) = engine_a
        .snapshot_to_store(&mut store, "art-lab05-a", "2026-12-27T16:00:01Z")
        .unwrap();
    let (rec_b, _, _) = engine_b
        .snapshot_to_store(&mut store, "art-lab05-b", "2026-12-27T16:00:01Z")
        .unwrap();
    assert_eq!(rec_a.state_digest, rec_b.state_digest);
    assert_eq!(rec_a.collisions_detected, 2);
    assert_eq!(evc_a.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac_a.content_digest).unwrap();
    let parsed: GameEngineReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, rec_a);

    // Adversarial 3: overflow de orçamento de ticks -> fail-closed
    assert!(matches!(
        engine_a.step(3),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // Adversarial 4: entidade fora dos limites do mundo (spawn e movimento) -> fail-closed
    let mut bounds_engine = Lab05GameEngine::new(cfg).unwrap();
    assert!(matches!(
        bounds_engine.spawn_entity(GameEntitySpec {
            entity_id: "ent-oob".to_string(),
            x: 480,
            y: 10,
            vx: 0,
            vy: 0,
            width: 30,
            height: 10,
        }),
        Err(UsfError::PolicyDenied { .. })
    ));
    bounds_engine
        .spawn_entity(GameEntitySpec {
            entity_id: "ent-fast".to_string(),
            x: 450,
            y: 10,
            vx: 10,
            vy: 0,
            width: 20,
            height: 20,
        })
        .unwrap();
    assert!(matches!(
        bounds_engine.step(1),
        Err(UsfError::PolicyDenied { .. })
    ));
    // Rollback atômico preservado em falha
    assert_eq!(bounds_engine.ticks_executed, 0);
}

// ============================================================================
// 2. LAB-08 (Browser): parser HTML/CSS restrito, DOM/layout e URL fail-closed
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

    // Adversarial 3: esquemas de URL não autorizados (javascript:, file://) -> fail-closed
    assert!(matches!(
        browser.parse_and_layout(r#"<div><a href="javascript:alert(1)">xss</a></div>"#, ""),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_and_layout(r#"<div><img src="file:///etc/passwd" /></div>"#, ""),
        Err(UsfError::PolicyDenied { .. })
    ));
}

// ============================================================================
// 3. LAB-16 (Window Manager): isolamento por TrustZone, z-order e geometria
// ============================================================================
#[test]
fn lab16_window_manager_trust_zone_isolation_and_geometry_fail_closed() {
    let cfg = WindowManagerConfig {
        max_windows: 3,
        screen_width: 1_920,
        screen_height: 1_080,
    };
    let mut wm = Lab16WindowManager::new(cfg).unwrap();

    // Positivo: duas janelas na mesma TrustZone (Z2) podem sobrepor com z-order determinístico,
    // e uma janela em Z3 ocupa região disjunta sem sobreposição.
    wm.register_window(WindowSpec {
        window_id: "win-z2-top".to_string(),
        trust_zone: TrustZone::Z2,
        z_index: 20,
        rect: WindowRect {
            x: 50,
            y: 50,
            width: 300,
            height: 200,
        },
    })
    .unwrap();
    wm.register_window(WindowSpec {
        window_id: "win-z2-base".to_string(),
        trust_zone: TrustZone::Z2,
        z_index: 10,
        rect: WindowRect {
            x: 0,
            y: 0,
            width: 300,
            height: 200,
        },
    })
    .unwrap();
    wm.register_window(WindowSpec {
        window_id: "win-z3-isolated".to_string(),
        trust_zone: TrustZone::Z3,
        z_index: 15,
        rect: WindowRect {
            x: 500,
            y: 0,
            width: 400,
            height: 300,
        },
    })
    .unwrap();

    let composed = wm.compose().unwrap();
    let order: Vec<&str> = composed.iter().map(|w| w.window_id.as_str()).collect();
    assert_eq!(order, vec!["win-z2-base", "win-z3-isolated", "win-z2-top"]);

    // Adversarial 1: overflow de janelas (> max_windows = 3) -> fail-closed
    assert!(matches!(
        wm.register_window(WindowSpec {
            window_id: "win-overflow".to_string(),
            trust_zone: TrustZone::Z2,
            z_index: 30,
            rect: WindowRect {
                x: 1_000,
                y: 0,
                width: 100,
                height: 100,
            },
        }),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // Adversarial 2: sobreposição entre TrustZones incompatíveis (Z1 sobre Z2) -> fail-closed
    let mut wm_iso = Lab16WindowManager::new(WindowManagerConfig::default()).unwrap();
    wm_iso
        .register_window(WindowSpec {
            window_id: "win-z2".to_string(),
            trust_zone: TrustZone::Z2,
            z_index: 1,
            rect: WindowRect {
                x: 100,
                y: 100,
                width: 200,
                height: 200,
            },
        })
        .unwrap();
    assert!(matches!(
        wm_iso.register_window(WindowSpec {
            window_id: "win-z1-overlap".to_string(),
            trust_zone: TrustZone::Z1,
            z_index: 2,
            rect: WindowRect {
                x: 250,
                y: 250,
                width: 200,
                height: 200,
            },
        }),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 3: geometria nula ou negativa -> fail-closed
    assert!(matches!(
        wm_iso.register_window(WindowSpec {
            window_id: "win-zero".to_string(),
            trust_zone: TrustZone::Z2,
            z_index: 3,
            rect: WindowRect {
                x: 10,
                y: 10,
                width: 0,
                height: 100,
            },
        }),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        wm_iso.register_window(WindowSpec {
            window_id: "win-neg".to_string(),
            trust_zone: TrustZone::Z2,
            z_index: 4,
            rect: WindowRect {
                x: -5,
                y: 10,
                width: 100,
                height: 100,
            },
        }),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Persistência + EVC PASS
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = wm
        .snapshot_to_store(&mut store, "art-lab16-wm", "2026-12-27T16:02:00Z")
        .unwrap();
    assert!(receipt.zone_isolation_verified);
    assert_eq!(receipt.window_count, 3);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: WindowManagerReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);
}

// ============================================================================
// 4. LAB-17 (GUI Toolkit): árvore imutável sem estado global (USF-I01)
// ============================================================================
#[test]
fn lab17_gui_toolkit_immutable_tree_cycles_and_depth_fail_closed() {
    let cfg = GuiToolkitConfig {
        max_depth: 3,
        max_widgets: 16,
        viewport_width: 640,
        viewport_height: 480,
    };

    let specs = vec![
        WidgetSpec {
            widget_id: "root".to_string(),
            kind: WidgetKind::Container,
            label: "Root".to_string(),
            width: 400,
            height: 200,
            children: vec!["panel".to_string()],
        },
        WidgetSpec {
            widget_id: "panel".to_string(),
            kind: WidgetKind::Container,
            label: "Panel".to_string(),
            width: 320,
            height: 120,
            children: vec!["btn-run".to_string()],
        },
        WidgetSpec {
            widget_id: "btn-run".to_string(),
            kind: WidgetKind::Button,
            label: "Executar".to_string(),
            width: 120,
            height: 40,
            children: Vec::new(),
        },
    ];

    // Positivo: árvore imutável + despacho funcional sem mutar o estado original (USF-I01)
    let gui_v0 = Lab17GuiToolkit::build_tree(cfg, "root", &specs).unwrap();
    assert_eq!(gui_v0.widget_count, 3);
    assert_eq!(gui_v0.max_observed_depth, 3);
    assert_eq!(gui_v0.dispatched_events, 0);

    let (gui_v1, ev_res) = gui_v0.dispatch_event(&WidgetEvent {
        kind: WidgetEventKind::Click,
        x: 12,
        y: 10,
        payload: "click-primary".to_string(),
    });
    assert!(ev_res.handled);
    assert_eq!(ev_res.target_widget_id.as_deref(), Some("btn-run"));
    assert_eq!(ev_res.propagation_path, vec!["btn-run", "panel", "root"]);
    // Instância original permanece imutável (zero estado global)
    assert_eq!(gui_v0.dispatched_events, 0);
    assert_eq!(gui_v1.dispatched_events, 1);

    // Adversarial 1: ciclo de widgets (a -> b -> a) -> fail-closed
    let cyclic_specs = vec![
        WidgetSpec {
            widget_id: "a".to_string(),
            kind: WidgetKind::Container,
            label: "A".to_string(),
            width: 100,
            height: 100,
            children: vec!["b".to_string()],
        },
        WidgetSpec {
            widget_id: "b".to_string(),
            kind: WidgetKind::Container,
            label: "B".to_string(),
            width: 100,
            height: 100,
            children: vec!["a".to_string()],
        },
    ];
    assert!(matches!(
        Lab17GuiToolkit::build_tree(cfg, "a", &cyclic_specs),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Adversarial 2: profundidade além de max_depth = 3 -> fail-closed
    let deep_specs = vec![
        WidgetSpec {
            widget_id: "w1".to_string(),
            kind: WidgetKind::Container,
            label: "1".to_string(),
            width: 200,
            height: 200,
            children: vec!["w2".to_string()],
        },
        WidgetSpec {
            widget_id: "w2".to_string(),
            kind: WidgetKind::Container,
            label: "2".to_string(),
            width: 180,
            height: 180,
            children: vec!["w3".to_string()],
        },
        WidgetSpec {
            widget_id: "w3".to_string(),
            kind: WidgetKind::Container,
            label: "3".to_string(),
            width: 160,
            height: 160,
            children: vec!["w4".to_string()],
        },
        WidgetSpec {
            widget_id: "w4".to_string(),
            kind: WidgetKind::Label,
            label: "4".to_string(),
            width: 120,
            height: 40,
            children: Vec::new(),
        },
    ];
    assert!(matches!(
        Lab17GuiToolkit::build_tree(cfg, "w1", &deep_specs),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // Persistência + EVC PASS
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = gui_v1
        .snapshot_to_store(&mut store, "art-lab17-gui", "2026-12-27T16:03:00Z")
        .unwrap();
    assert!(receipt.stateless_verified);
    assert_eq!(receipt.dispatched_events, 1);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: GuiToolkitReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);
}

// ============================================================================
// 5. LAB-19 (IDE Workbench P7): portas PC + SettingsIntent fail-closed (USF-I15 / TH-12)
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

    // Persistência + EVC PASS
    let mut store = ArtifactStore::new();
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
// 6. E2E Bloco F9: orquestração dos 5 laboratórios (20/25 -> 25/25) via ExecutionBroker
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
        Lab05GameEngine::validated_manifest(canonical_struct_digest(&ucc_05).unwrap()).unwrap(),
        Lab06ExprCompiler::manifest(canonical_struct_digest(&ucc_06).unwrap()),
        Lab08Browser::validated_manifest(canonical_struct_digest(&ucc_08).unwrap()).unwrap(),
        Lab16WindowManager::validated_manifest(canonical_struct_digest(&ucc_16).unwrap()).unwrap(),
        Lab17GuiToolkit::validated_manifest(canonical_struct_digest(&ucc_17).unwrap()).unwrap(),
        Lab19IdeWorkbench::validated_manifest(canonical_struct_digest(&ucc_19).unwrap()).unwrap(),
    ];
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

    // 1. Validar manifestos, UCCs e ligação PC (LAB-06 -> LAB-19) no BuildOrchestrator
    let plan = BuildOrchestrator::new()
        .plan_build(&manifests, &components, &[], &BTreeMap::new(), &port_links)
        .unwrap();
    assert_eq!(
        plan.build_order,
        vec!["LAB-05", "LAB-06", "LAB-08", "LAB-16", "LAB-17", "LAB-19"]
    );
    assert_eq!(plan.verified_links.len(), 1);

    // 2. Executar LAB-05 via ExecutionBroker
    let (ec_05, lc_05) = issue_f9_ec(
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
            engine.spawn_entity(GameEntitySpec {
                entity_id: "hero".to_string(),
                x: 0,
                y: 0,
                vx: 1,
                vy: 0,
                width: 16,
                height: 16,
            })?;
            engine.step(2)?;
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
    let (ec_08, lc_08) = issue_f9_ec(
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
    let (ec_16, lc_16) = issue_f9_ec(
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
            wm.register_window(WindowSpec {
                window_id: "w-z2".to_string(),
                trust_zone: TrustZone::Z2,
                z_index: 1,
                rect: WindowRect {
                    x: 0,
                    y: 0,
                    width: 400,
                    height: 300,
                },
            })?;
            let (rec, ac, evc) =
                wm.snapshot_to_store(&mut store, "art-e2e-lab16", "2026-12-27T16:00:03Z")?;
            assert!(rec.zone_isolation_verified);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_16.output_bytes).unwrap())
        .is_ok());

    // 5. Executar LAB-17 via ExecutionBroker
    let (ec_17, lc_17) = issue_f9_ec(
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
            let gui = Lab17GuiToolkit::build_tree(
                GuiToolkitConfig::default(),
                "root",
                &[WidgetSpec {
                    widget_id: "root".to_string(),
                    kind: WidgetKind::Container,
                    label: "Root".to_string(),
                    width: 300,
                    height: 100,
                    children: Vec::new(),
                }],
            )?;
            let (gui_after, _) = gui.dispatch_event(&WidgetEvent {
                kind: WidgetEventKind::Focus,
                x: 10,
                y: 10,
                payload: "focus".to_string(),
            });
            let (rec, ac, evc) =
                gui_after.snapshot_to_store(&mut store, "art-e2e-lab17", "2026-12-27T16:00:04Z")?;
            assert!(rec.stateless_verified);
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
    let (ec_19, lc_19) = issue_f9_ec(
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
}
