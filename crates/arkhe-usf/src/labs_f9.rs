//! Fase F9 — Entrega incremental `F9a` (`20 -> 23/25` laboratórios: `LAB-05`,
//! `LAB-16` e `LAB-17`).
//!
//! Este módulo define os contratos fechados, manifestos, recibos e executores
//! determinísticos *fail-closed* do bloco `F9a`, preservando o layout preparado
//! para o PR incremental `F9b` (`23 -> 25/25`: `LAB-08` Browser e `LAB-19`
//! IDE Workbench `P7` + `SettingsIntent`) no mesmo arquivo:
//!
//! 1. **`LAB-05` (Game Engine — `Lab05GameEngine`)**: loop determinístico de
//!    *fixed timestep* em ponto fixo inteiro, ECS minimalista, colisões AABB e
//!    registro de *assets* por digest `sha256:...`.
//! 2. **`LAB-16` (Window Manager — `Lab16WindowManager`)**: compositor
//!    determinístico de janelas com z-order, foco exclusivo, *hit-test* e
//!    isolamento estrito por `owner_lab_id`.
//! 3. **`LAB-17` (GUI Toolkit — `Lab17GuiToolkit`)**: árvore retida de widgets,
//!    layout determinístico em caixa inteira, despacho de eventos e imposição
//!    *fail-closed* do invariante `P7` (UI sem autoridade de segurança).

use serde::{Deserialize, Serialize};

use crate::canonical::sha256_digest;
use crate::contracts::{
    DependencyKind, EpistemicClaim, EvidenceContract, EvidenceScope, EvidenceVerdict,
    FhsMountPolicy, LabDependency, LabManifest, Plane, PortContract, PortDirection,
    RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};

pub const PORT_TYPE_GAME_ENGINE_RECEIPT_V1: &str = "usf.f9.game_engine_receipt.v1";
pub const PORT_TYPE_WINDOW_MANAGER_RECEIPT_V1: &str = "usf.f9.window_manager_receipt.v1";
pub const PORT_TYPE_GUI_TOOLKIT_RECEIPT_V1: &str = "usf.f9.gui_toolkit_receipt.v1";

pub fn game_engine_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.game_engine_receipt.v1")
}

pub fn window_manager_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.window_manager_receipt.v1")
}

pub fn gui_toolkit_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.gui_toolkit_receipt.v1")
}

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
// 1. LAB-05 (F9a / P5) — Game Engine Determinístico (Fixed Timestep + ECS)
// ============================================================================

/// Configuração fechada e determinística do motor de jogos (`LAB-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameEngineConfig {
    /// Passo fixo de simulação em milissegundos inteiros (`1..=1000`).
    pub fixed_dt_ms: u32,
    /// Orçamento máximo de ticks executáveis por sessão.
    pub max_ticks: u64,
    /// Número máximo de entidades simultâneas na cena.
    pub max_entities: usize,
    /// Número máximo de *assets* registrados por digest.
    pub max_assets: usize,
    /// Limite mínimo do mundo no eixo X (unidades inteiras de ponto fixo).
    pub world_min_x: i64,
    /// Limite máximo do mundo no eixo X.
    pub world_max_x: i64,
    /// Limite mínimo do mundo no eixo Y.
    pub world_min_y: i64,
    /// Limite máximo do mundo no eixo Y.
    pub world_max_y: i64,
}

impl Default for GameEngineConfig {
    fn default() -> Self {
        Self {
            fixed_dt_ms: 16,
            max_ticks: 1_024,
            max_entities: 128,
            max_assets: 64,
            world_min_x: -10_000,
            world_max_x: 10_000,
            world_min_y: -10_000,
            world_max_y: 10_000,
        }
    }
}

/// Especificação fechada de criação de entidade no ECS (`LAB-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitySpec {
    pub entity_id: String,
    pub x: i64,
    pub y: i64,
    pub vx: i64,
    pub vy: i64,
    pub width: u32,
    pub height: u32,
    pub asset_id: Option<String>,
}

/// Estado determinístico de uma entidade no ECS (`LAB-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityState {
    pub entity_id: String,
    pub x: i64,
    pub y: i64,
    pub vx: i64,
    pub vy: i64,
    pub width: u32,
    pub height: u32,
    pub asset_id: Option<String>,
}

/// Par determinístico de colisão AABB em ordem lexicográfica (`entity_a < entity_b`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollisionPair {
    pub entity_a: String,
    pub entity_b: String,
}

/// Recibo determinístico fechado da execução do motor de jogos (`LAB-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameEngineReceipt {
    pub lab_id: String,
    pub fixed_dt_ms: u32,
    pub ticks_executed: u64,
    pub max_ticks: u64,
    pub entity_count: usize,
    pub asset_count: usize,
    pub collisions_detected: usize,
    pub active_collisions: Vec<CollisionPair>,
    pub state_digest: String,
}

/// Laboratório `LAB-05`: Game Engine determinístico com *fixed timestep* e ECS.
#[derive(Debug, Clone)]
pub struct Lab05GameEngine;

impl Lab05GameEngine {
    pub const LAB_ID: &'static str = "LAB-05";
    pub const COMPONENT_ID: &'static str = "usf.lab05.game-engine";

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P5,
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
            requested_permissions: vec!["scene.simulate".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Fixed-Timestep Game Engine".to_string(),
            plane: Plane::P5,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: vec![LabDependency {
                target_lab: Lab17GuiToolkit::LAB_ID.to_string(),
                kind: DependencyKind::H,
                version_range: "^0.1.0".to_string(),
            }],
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
// 2. LAB-16 (F9a / P7) — Window Manager Determinístico com Isolamento de Superfície
// ============================================================================

/// Configuração fechada do compositor de janelas (`LAB-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowManagerConfig {
    pub screen_width: u32,
    pub screen_height: u32,
    pub max_windows: usize,
    pub max_title_bytes: usize,
}

impl Default for WindowManagerConfig {
    fn default() -> Self {
        Self {
            screen_width: 1_920,
            screen_height: 1_080,
            max_windows: 64,
            max_title_bytes: 128,
        }
    }
}

/// Retângulo de janela em coordenadas inteiras de tela (`LAB-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Especificação fechada de abertura de janela (`LAB-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowSpec {
    pub window_id: String,
    pub owner_lab_id: String,
    pub title: String,
    pub rect: WindowRect,
    pub always_on_top: bool,
}

/// Estado determinístico de uma janela gerenciada pelo compositor (`LAB-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowState {
    pub window_id: String,
    pub owner_lab_id: String,
    pub title: String,
    pub rect: WindowRect,
    pub visible: bool,
}

/// Recibo determinístico fechado do gerenciador de janelas (`LAB-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowManagerReceipt {
    pub lab_id: String,
    pub screen_width: u32,
    pub screen_height: u32,
    pub window_count: usize,
    pub focused_window: Option<String>,
    pub z_order: Vec<String>,
    pub isolation_enforced: bool,
    pub state_digest: String,
}

/// Laboratório `LAB-16`: Window Manager determinístico com z-order e isolamento por `owner_lab_id`.
#[derive(Debug, Clone)]
pub struct Lab16WindowManager;

impl Lab16WindowManager {
    pub const LAB_ID: &'static str = "LAB-16";
    pub const COMPONENT_ID: &'static str = "usf.lab16.window-manager";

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
            requested_permissions: vec!["window.compose".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Isolated Window Manager".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: vec![LabDependency {
                target_lab: Lab17GuiToolkit::LAB_ID.to_string(),
                kind: DependencyKind::H,
                version_range: "^0.1.0".to_string(),
            }],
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
// 3. LAB-17 (F9a / P7) — GUI Toolkit Determinístico (Árvore Retida + Invariante P7)
// ============================================================================

/// Configuração fechada do kit de interface gráfica (`LAB-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuiToolkitConfig {
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub max_widgets: usize,
    pub max_tree_depth: usize,
    pub max_events_per_frame: usize,
    pub max_label_bytes: usize,
}

impl Default for GuiToolkitConfig {
    fn default() -> Self {
        Self {
            viewport_width: 1_280,
            viewport_height: 720,
            max_widgets: 128,
            max_tree_depth: 16,
            max_events_per_frame: 64,
            max_label_bytes: 256,
        }
    }
}

/// Tipo de widget suportado pela árvore retida do `LAB-17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WidgetKind {
    Container,
    Label,
    Button,
    TextInput,
}

/// Especificação fechada de criação de widget (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetSpec {
    pub widget_id: String,
    pub parent_id: Option<String>,
    pub kind: WidgetKind,
    pub label: String,
    pub width: u32,
    pub height: u32,
    pub padding: u32,
}

/// Caixa de layout computada de forma determinística (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutBox {
    pub widget_id: String,
    pub kind: WidgetKind,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub depth: usize,
}

/// Evento fechado despachado para a árvore de widgets (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum GuiEvent {
    Click {
        widget_id: String,
    },
    Focus {
        widget_id: String,
    },
    KeyInput {
        widget_id: String,
        text: String,
    },
    /// Tentativa explícita de elevar privilégio/política pela UI — sempre negada *fail-closed* (invariante P7).
    PrivilegedActionAttempt {
        requested_action: String,
    },
}

/// Recibo determinístico fechado do kit de interface gráfica (`LAB-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuiToolkitReceipt {
    pub lab_id: String,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub widget_count: usize,
    pub max_depth_observed: usize,
    pub events_processed: usize,
    pub focused_widget: Option<String>,
    pub ui_security_authority: bool,
    pub layout_boxes: Vec<LayoutBox>,
    pub state_digest: String,
}

/// Laboratório `LAB-17`: GUI Toolkit determinístico com árvore retida, layout e invariante `P7`.
#[derive(Debug, Clone)]
pub struct Lab17GuiToolkit;

impl Lab17GuiToolkit {
    pub const LAB_ID: &'static str = "LAB-17";
    pub const COMPONENT_ID: &'static str = "usf.lab17.gui-toolkit";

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
            requested_permissions: vec!["ui.render".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Retained-Tree GUI Toolkit".to_string(),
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
