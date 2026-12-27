//! Fase F9 — Bloco `F9` (`20/25 -> 25/25` laboratórios reais: `LAB-05`, `LAB-08`,
//! `LAB-16`, `LAB-17` e `LAB-19`).
//!
//! Este módulo define os contratos fechados (`#[serde(deny_unknown_fields)]`),
//! constantes de portas `PC`, recibos canônicos e manifestos `usf.lab.manifest.v1`
//! validados contra `CANONICAL_LAB_CATALOG`, bem como os 5 laboratórios determinísticos
//! *fail-closed* integrados a `BuildOrchestrator`, `PolicyEngine`, `ExecutionBroker`,
//! `FhsMountPolicy` e `ArtifactStore`:
//!
//! 1. **`LAB-05` (Game Engine — `Lab05GameEngine`)**: simulação *fixed-timestep*
//!    determinística com limites de entidades/ticks e colisão AABB.
//! 2. **`LAB-08` (Browser — `Lab08Browser`)**: parser HTML/CSS restrito com árvore
//!    DOM/layout determinística e bloqueio *fail-closed* de profundidade, tags
//!    malformadas e esquemas de URL não autorizados (`javascript:`, `file://`).
//! 3. **`LAB-16` (Window Manager — `Lab16WindowManager`)**: compositor de janelas e
//!    *z-order* isolado por `TrustZone`.
//! 4. **`LAB-17` (GUI Toolkit — `Lab17GuiToolkit`)**: árvore de widgets imutável com
//!    layout e despacho de eventos sem estado global (`USF-I01`).
//! 5. **`LAB-19` (IDE — `Lab19IdeWorkbench`)**: fluxo Workbench em `Plane::P7`
//!    conectado via portas `PC` explícitas a compilação/diagnóstico e submissão
//!    obrigatória de `SettingsIntent` ao `PolicyEngine` (`USF-I15` / `TH-12`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::sha256_digest;
use crate::contracts::{
    validate_lab_domain, EpistemicClaim, EvidenceContract, EvidenceScope, EvidenceVerdict,
    FhsMountPolicy, LabManifest, Plane, PortContract, PortDirection, RuntimeCycleSpec,
    TransportBinding, TrustZone, UniversalComponentContract, UsfError, SCHEMA_EVC_V1,
    SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::labs::{bytecode_schema_ref, PORT_TYPE_BYTECODE_V1};

pub const PORT_TYPE_GAME_ENGINE_RECEIPT_V1: &str = "usf.f9.game_engine_receipt.v1";
pub const PORT_TYPE_BROWSER_DOM_RECEIPT_V1: &str = "usf.f9.browser_dom_receipt.v1";
pub const PORT_TYPE_WINDOW_MANAGER_RECEIPT_V1: &str = "usf.f9.window_manager_receipt.v1";
pub const PORT_TYPE_GUI_TOOLKIT_RECEIPT_V1: &str = "usf.f9.gui_toolkit_receipt.v1";
pub const PORT_TYPE_IDE_WORKBENCH_RECEIPT_V1: &str = "usf.f9.ide_workbench_receipt.v1";

pub fn game_engine_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.game_engine_receipt.v1")
}

pub fn browser_dom_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.browser_dom_receipt.v1")
}

pub fn window_manager_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.window_manager_receipt.v1")
}

pub fn gui_toolkit_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.gui_toolkit_receipt.v1")
}

pub fn ide_workbench_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.ide_workbench_receipt.v1")
}

/// Valida os 5 identificadores e domínios oficiais do Bloco F9 contra `CANONICAL_LAB_CATALOG`.
pub fn validate_f9_catalog() -> Result<(), UsfError> {
    validate_lab_domain(Lab05GameEngine::LAB_ID, Lab05GameEngine::CANONICAL_DOMAIN)?;
    validate_lab_domain(Lab08Browser::LAB_ID, Lab08Browser::CANONICAL_DOMAIN)?;
    validate_lab_domain(
        Lab16WindowManager::LAB_ID,
        Lab16WindowManager::CANONICAL_DOMAIN,
    )?;
    validate_lab_domain(Lab17GuiToolkit::LAB_ID, Lab17GuiToolkit::CANONICAL_DOMAIN)?;
    validate_lab_domain(
        Lab19IdeWorkbench::LAB_ID,
        Lab19IdeWorkbench::CANONICAL_DOMAIN,
    )?;
    Ok(())
}

/// Constrói um `EvidenceContract` (`EVC`) canônico com `verdict = PASS` para o Bloco F9.
pub fn build_f9_evidence(
    evidence_id: String,
    lab_id: &str,
    check_id: &str,
    subject_digest: String,
    observed_at_utc: &str,
) -> Result<EvidenceContract, UsfError> {
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id,
        subject_artifact_digest: subject_digest.clone(),
        scope: EvidenceScope {
            lab_id: lab_id.to_string(),
            environment: "usf-f9-deterministic-sandbox".to_string(),
            constraints: vec!["fail-closed".to_string(), "no-network".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: check_id.to_string(),
        artifact_refs: vec![subject_digest],
        no_auto_generalization: true,
        observed_at_utc: observed_at_utc.to_string(),
    };
    evc.validate()?;
    Ok(evc)
}

// ============================================================================
// 1. LAB-05 (F9 / P7) — Game Engine Determinístico (Contratos Fechados)
// ============================================================================

/// Configuração fechada da simulação *fixed-timestep* (`LAB-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameEngineConfig {
    pub dt_ms: u64,
    pub max_ticks: u64,
    pub max_entities: usize,
    pub world_min_x: i64,
    pub world_max_x: i64,
    pub world_min_y: i64,
    pub world_max_y: i64,
}

impl Default for GameEngineConfig {
    fn default() -> Self {
        Self {
            dt_ms: 16,
            max_ticks: 1_000,
            max_entities: 128,
            world_min_x: -10_000,
            world_max_x: 10_000,
            world_min_y: -10_000,
            world_max_y: 10_000,
        }
    }
}

/// Especificação fechada de entidade AABB no mundo determinístico (`LAB-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameEntitySpec {
    pub entity_id: String,
    pub x: i64,
    pub y: i64,
    pub vx: i64,
    pub vy: i64,
    pub width: i64,
    pub height: i64,
}

/// Estado instantâneo de uma entidade AABB após simulação (`LAB-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameEntityState {
    pub entity_id: String,
    pub x: i64,
    pub y: i64,
    pub vx: i64,
    pub vy: i64,
    pub width: i64,
    pub height: i64,
}

/// Par determinístico de colisão AABB detectado em um tick (`LAB-05`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AabbCollision {
    pub tick: u64,
    pub entity_a: String,
    pub entity_b: String,
}

/// Recibo determinístico fechado da execução do motor de jogos (`LAB-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameEngineReceipt {
    pub dt_ms: u64,
    pub ticks_executed: u64,
    pub max_ticks: u64,
    pub entity_count: usize,
    pub collisions_detected: usize,
    pub collisions: Vec<AabbCollision>,
    pub state_digest: String,
}

/// Laboratório `LAB-05`: motor de jogos *fixed-timestep* determinístico com colisão AABB.
#[derive(Debug, Clone)]
pub struct Lab05GameEngine {
    pub config: GameEngineConfig,
    pub ticks_executed: u64,
    pub entities: BTreeMap<String, GameEntityState>,
    pub collisions: Vec<AabbCollision>,
}

impl Lab05GameEngine {
    pub const LAB_ID: &'static str = "LAB-05";
    pub const COMPONENT_ID: &'static str = "usf.lab05.game-engine";
    pub const CANONICAL_DOMAIN: &'static str = "Game Engine";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P7,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "game_engine_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_GAME_ENGINE_RECEIPT_V1.to_string(),
                schema_ref: game_engine_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["game.simulate".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn validated_manifest(ucc_ref: String) -> Result<LabManifest, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        let manifest = LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Fixed-Timestep Game Engine".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Fixed-Timestep Game Engine".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 2. LAB-08 (F9 / P7) — Browser Restrito DOM/CSS (Contratos Fechados)
// ============================================================================

/// Configuração fechada do parser HTML/CSS e layout DOM (`LAB-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserConfig {
    pub max_dom_depth: usize,
    pub max_nodes: usize,
    pub max_input_bytes: usize,
    pub viewport_width: u32,
    pub viewport_height: u32,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            max_dom_depth: 16,
            max_nodes: 256,
            max_input_bytes: 32_768,
            viewport_width: 1_280,
            viewport_height: 720,
        }
    }
}

/// Nó determinístico da árvore DOM restrita (`LAB-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomNode {
    pub node_id: usize,
    pub tag: String,
    pub attributes: BTreeMap<String, String>,
    pub text: String,
    pub depth: usize,
    pub children: Vec<DomNode>,
}

/// Caixa de layout determinística computada a partir da árvore DOM + CSS (`LAB-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutBox {
    pub node_id: usize,
    pub tag: String,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Recibo determinístico fechado da execução do navegador restrito (`LAB-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserDomReceipt {
    pub node_count: usize,
    pub max_observed_depth: usize,
    pub css_rules_applied: usize,
    pub layout_box_count: usize,
    pub dom_digest: String,
    pub layout_digest: String,
}

/// Laboratório `LAB-08`: parser HTML/CSS restrito + árvore DOM/layout determinística.
#[derive(Debug, Clone)]
pub struct Lab08Browser {
    pub config: BrowserConfig,
    pub root: Option<DomNode>,
    pub layout_boxes: Vec<LayoutBox>,
    pub css_rules_applied: usize,
    pub node_count: usize,
    pub max_observed_depth: usize,
}

impl Lab08Browser {
    pub const LAB_ID: &'static str = "LAB-08";
    pub const COMPONENT_ID: &'static str = "usf.lab08.browser";
    pub const CANONICAL_DOMAIN: &'static str = "Browser";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P7,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "browser_dom_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_BROWSER_DOM_RECEIPT_V1.to_string(),
                schema_ref: browser_dom_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["browser.parse".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn validated_manifest(ucc_ref: String) -> Result<LabManifest, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        let manifest = LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Restricted Deterministic HTML/CSS Browser".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Restricted Deterministic HTML/CSS Browser".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 3. LAB-16 (F9 / P7) — Window Manager Isolado por TrustZone (Contratos Fechados)
// ============================================================================

/// Configuração fechada do compositor de janelas (`LAB-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowManagerConfig {
    pub max_windows: usize,
    pub screen_width: i64,
    pub screen_height: i64,
}

impl Default for WindowManagerConfig {
    fn default() -> Self {
        Self {
            max_windows: 64,
            screen_width: 3_840,
            screen_height: 2_160,
        }
    }
}

/// Retângulo geométrico fechado de uma janela (`LAB-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowRect {
    pub x: i64,
    pub y: i64,
    pub width: i64,
    pub height: i64,
}

/// Especificação fechada de janela com zona de confiança e `z_index` (`LAB-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowSpec {
    pub window_id: String,
    pub trust_zone: TrustZone,
    pub z_index: u32,
    pub rect: WindowRect,
}

/// Entrada ordenada no plano de composição determinístico (`LAB-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositedWindow {
    pub window_id: String,
    pub trust_zone: TrustZone,
    pub z_index: u32,
    pub rect: WindowRect,
}

/// Recibo determinístico fechado da composição de janelas (`LAB-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowManagerReceipt {
    pub window_count: usize,
    pub max_windows: usize,
    pub zone_isolation_verified: bool,
    pub z_order: Vec<String>,
    pub composition_digest: String,
}

/// Laboratório `LAB-16`: compositor de janelas e *z-order* isolado por `TrustZone`.
#[derive(Debug, Clone)]
pub struct Lab16WindowManager {
    pub config: WindowManagerConfig,
    pub windows: BTreeMap<String, WindowSpec>,
}

impl Lab16WindowManager {
    pub const LAB_ID: &'static str = "LAB-16";
    pub const COMPONENT_ID: &'static str = "usf.lab16.window-manager";
    pub const CANONICAL_DOMAIN: &'static str = "Window Manager";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P7,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "window_manager_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_WINDOW_MANAGER_RECEIPT_V1.to_string(),
                schema_ref: window_manager_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["wm.compose".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn validated_manifest(ucc_ref: String) -> Result<LabManifest, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        let manifest = LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "TrustZone-Isolated Window Manager Compositor".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "TrustZone-Isolated Window Manager Compositor".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 4. LAB-17 (F9 / P7) — GUI Toolkit Imutável sem Estado Global (Contratos Fechados)
// ============================================================================

/// Configuração fechada da árvore de widgets imutável (`LAB-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuiToolkitConfig {
    pub max_depth: usize,
    pub max_widgets: usize,
    pub viewport_width: u32,
    pub viewport_height: u32,
}

impl Default for GuiToolkitConfig {
    fn default() -> Self {
        Self {
            max_depth: 12,
            max_widgets: 256,
            viewport_width: 1_280,
            viewport_height: 720,
        }
    }
}

/// Tipo fechado de widget na árvore imutável (`LAB-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WidgetKind {
    Container,
    Label,
    Button,
    Input,
}

/// Especificação fechada de um nó de widget para construção validada (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetSpec {
    pub widget_id: String,
    pub kind: WidgetKind,
    pub label: String,
    pub width: u32,
    pub height: u32,
    pub children: Vec<String>,
}

/// Nó validado e imutável da árvore de widgets (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetNode {
    pub widget_id: String,
    pub kind: WidgetKind,
    pub label: String,
    pub width: u32,
    pub height: u32,
    pub depth: usize,
    pub children: Vec<WidgetNode>,
}

/// Caixa de layout determinística produzida para cada widget (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetLayoutBox {
    pub widget_id: String,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Tipo de evento despachado sobre a árvore de widgets (`LAB-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WidgetEventKind {
    Click,
    Focus,
    KeyPress,
}

/// Evento fechado despachado de forma pura sobre a árvore imutável (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetEvent {
    pub kind: WidgetEventKind,
    pub x: u32,
    pub y: u32,
    pub payload: String,
}

/// Resultado determinístico do despacho de eventos (sem mutação global — `USF-I01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetEventResult {
    pub target_widget_id: Option<String>,
    pub propagation_path: Vec<String>,
    pub handled: bool,
}

/// Recibo determinístico fechado da execução do toolkit GUI (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuiToolkitReceipt {
    pub widget_count: usize,
    pub max_observed_depth: usize,
    pub stateless_verified: bool,
    pub dispatched_events: usize,
    pub tree_digest: String,
    pub layout_digest: String,
}

/// Laboratório `LAB-17`: árvore de widgets imutável sem estado global (`USF-I01`).
#[derive(Debug, Clone)]
pub struct Lab17GuiToolkit {
    pub config: GuiToolkitConfig,
    pub root: WidgetNode,
    pub layout: Vec<WidgetLayoutBox>,
    pub widget_count: usize,
    pub max_observed_depth: usize,
    pub dispatched_events: usize,
}

impl Lab17GuiToolkit {
    pub const LAB_ID: &'static str = "LAB-17";
    pub const COMPONENT_ID: &'static str = "usf.lab17.gui-toolkit";
    pub const CANONICAL_DOMAIN: &'static str = "GUI Toolkit";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P7,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "gui_toolkit_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_GUI_TOOLKIT_RECEIPT_V1.to_string(),
                schema_ref: gui_toolkit_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["gui.layout".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn validated_manifest(ucc_ref: String) -> Result<LabManifest, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        let manifest = LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Immutable Stateless GUI Toolkit".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Immutable Stateless GUI Toolkit".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 5. LAB-19 (F9 / P7) — IDE Workbench com Portas PC e SettingsIntent (Contratos)
// ============================================================================

/// Configuração fechada do Workbench IDE (`LAB-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeWorkbenchConfig {
    pub max_source_bytes: usize,
    pub max_diagnostics: usize,
    pub trust_zone: TrustZone,
}

impl Default for IdeWorkbenchConfig {
    fn default() -> Self {
        Self {
            max_source_bytes: 32_768,
            max_diagnostics: 128,
            trust_zone: TrustZone::Z2,
        }
    }
}

/// Severidade fechada de diagnóstico emitido pelo Workbench IDE (`LAB-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdeDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Diagnóstico determinístico produzido durante compilação no Workbench (`LAB-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeDiagnostic {
    pub code: String,
    pub severity: IdeDiagnosticSeverity,
    pub message: String,
}

/// Relatório fechado da compilação via porta `PC` (`PORT_TYPE_BYTECODE_V1`) no `LAB-19`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeCompileReport {
    pub source_digest: String,
    pub bytecode_digest: Option<String>,
    pub instruction_count: usize,
    pub diagnostics: Vec<IdeDiagnostic>,
    pub compiled_ok: bool,
}

/// Recibo determinístico fechado do Workbench IDE (`LAB-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeWorkbenchReceipt {
    pub plane: Plane,
    pub compilations_run: usize,
    pub diagnostics_count: usize,
    pub applied_settings_count: usize,
    pub settings_intent_enforced: bool,
    pub last_bytecode_digest: Option<String>,
    pub state_digest: String,
}

/// Laboratório `LAB-19`: Workbench IDE em `Plane::P7` conectado via portas `PC` explícitas
/// à compilação (`LAB-06`) e protegido por `SettingsIntent` obrigatório (`USF-I15` / `TH-12`).
#[derive(Debug, Clone)]
pub struct Lab19IdeWorkbench {
    pub config: IdeWorkbenchConfig,
    pub compilations_run: usize,
    pub diagnostics: Vec<IdeDiagnostic>,
    pub last_bytecode_digest: Option<String>,
    pub applied_settings: BTreeMap<String, String>,
}

impl Lab19IdeWorkbench {
    pub const LAB_ID: &'static str = "LAB-19";
    pub const COMPONENT_ID: &'static str = "usf.lab19.ide-workbench";
    pub const CANONICAL_DOMAIN: &'static str = "IDE";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P7,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![
                PortContract {
                    schema_version: SCHEMA_PC_V1.to_string(),
                    port_id: "compiler_bytecode_in".to_string(),
                    direction: PortDirection::In,
                    port_type: PORT_TYPE_BYTECODE_V1.to_string(),
                    schema_ref: bytecode_schema_ref(),
                    version_range: "^0.1.0".to_string(),
                    transport_binding: Some(TransportBinding::InProcessIpc),
                },
                PortContract {
                    schema_version: SCHEMA_PC_V1.to_string(),
                    port_id: "ide_workbench_receipt_out".to_string(),
                    direction: PortDirection::Out,
                    port_type: PORT_TYPE_IDE_WORKBENCH_RECEIPT_V1.to_string(),
                    schema_ref: ide_workbench_receipt_schema_ref(),
                    version_range: "^0.1.0".to_string(),
                    transport_binding: Some(TransportBinding::InProcessIpc),
                },
            ],
            requested_permissions: vec![
                "ide.compile".to_string(),
                "ide.settings.intent".to_string(),
                "artifact.write".to_string(),
            ],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn validated_manifest(ucc_ref: String) -> Result<LabManifest, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        let manifest = LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic P7 IDE Workbench".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic P7 IDE Workbench".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}
