//! Fase F9 — Bloco `F9` completo (`20 -> 25/25` laboratórios: `LAB-05`,
//! `LAB-08`, `LAB-16`, `LAB-17` e `LAB-19`).
//!
//! Este módulo define os contratos fechados, manifestos, recibos e executores
//! determinísticos *fail-closed* do bloco `F9` (`F9a` + `F9b`):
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
//! 4. **`LAB-08` (Browser — `Lab08Browser`)**: parser HTML/CSS restrito com
//!    árvore DOM/layout determinística e bloqueio *fail-closed* de profundidade,
//!    tags malformadas e esquemas de URL não autorizados (`javascript:`, `file://`).
//! 5. **`LAB-19` (IDE — `Lab19IdeWorkbench`)**: fluxo Workbench em `Plane::P7`
//!    conectado via portas `PC` explícitas a compilação/diagnóstico e submissão
//!    obrigatória de `SettingsIntent` ao `PolicyEngine` (`USF-I15` / `TH-12`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crate::contracts::{
    is_valid_lab_id, is_valid_sha256_digest, validate_lab_domain, ArtifactContract,
    CanonicalizationMode, DependencyKind, EpistemicClaim, EvidenceContract, EvidenceScope,
    EvidenceVerdict, FhsMountPolicy, LabDependency, LabManifest, Plane, PortContract,
    PortDirection, RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract,
    UsfError, SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::labs::{bytecode_schema_ref, PORT_TYPE_BYTECODE_V1};
use crate::store::ArtifactStore;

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
    validate_lab_domain(Lab05GameEngine::LAB_ID, "Game Engine")?;
    validate_lab_domain(Lab08Browser::LAB_ID, Lab08Browser::CANONICAL_DOMAIN)?;
    validate_lab_domain(Lab16WindowManager::LAB_ID, "Window Manager")?;
    validate_lab_domain(Lab17GuiToolkit::LAB_ID, "GUI Toolkit")?;
    validate_lab_domain(
        Lab19IdeWorkbench::LAB_ID,
        Lab19IdeWorkbench::CANONICAL_DOMAIN,
    )?;
    Ok(())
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

fn validate_non_empty_id(field: &str, value: &str, max_len: usize) -> Result<(), UsfError> {
    if value.is_empty()
        || value.len() > max_len
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "identificador '{field}' inválido: deve ser não vazio, sem espaços/controle e <= {max_len} bytes"
            ),
        });
    }
    Ok(())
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

#[derive(Serialize)]
struct GameStatePreimage<'a> {
    fixed_dt_ms: u32,
    ticks_executed: u64,
    entities: &'a BTreeMap<String, EntityState>,
    assets: &'a BTreeMap<String, String>,
    active_collisions: &'a [CollisionPair],
}

/// Laboratório `LAB-05`: Game Engine determinístico com *fixed timestep* e ECS.
#[derive(Debug, Clone)]
pub struct Lab05GameEngine {
    config: GameEngineConfig,
    ticks_executed: u64,
    entities: BTreeMap<String, EntityState>,
    assets: BTreeMap<String, String>,
    total_collisions: usize,
    last_collisions: Vec<CollisionPair>,
}

impl Lab05GameEngine {
    pub const LAB_ID: &'static str = "LAB-05";
    pub const COMPONENT_ID: &'static str = "usf.lab05.game-engine";

    pub fn new(config: GameEngineConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, "Game Engine")?;
        if config.fixed_dt_ms == 0
            || config.fixed_dt_ms > 1_000
            || config.max_ticks == 0
            || config.max_entities == 0
            || config.max_assets == 0
            || config.world_min_x >= config.world_max_x
            || config.world_min_y >= config.world_max_y
        {
            return Err(UsfError::SchemaValidation {
                detail: "GameEngineConfig inválido: fixed_dt_ms em 1..=1000, limites > 0 e bounds do mundo válidos"
                    .to_string(),
            });
        }
        Ok(Self {
            config,
            ticks_executed: 0,
            entities: BTreeMap::new(),
            assets: BTreeMap::new(),
            total_collisions: 0,
            last_collisions: Vec::new(),
        })
    }

    /// Registra um *asset* por identidade de conteúdo (`sha256:<64 hex lowercase>`).
    pub fn register_asset(&mut self, asset_id: &str, content_digest: &str) -> Result<(), UsfError> {
        validate_non_empty_id("asset_id", asset_id, 64)?;
        if !is_valid_sha256_digest(content_digest) {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: asset_id.to_string(),
                detail: format!(
                    "digest de asset inválido para '{asset_id}': esperado sha256:<64 hex lowercase>"
                ),
            });
        }
        if self.assets.contains_key(asset_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("asset '{asset_id}' já registrado (imutável por identidade)"),
            });
        }
        if self.assets.len() >= self.config.max_assets {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "limite de assets excedido ({} >= {})",
                    self.assets.len(),
                    self.config.max_assets
                ),
            });
        }
        self.assets
            .insert(asset_id.to_string(), content_digest.to_string());
        Ok(())
    }

    fn check_entity_bounds(&self, x: i64, y: i64, width: u32, height: u32) -> Result<(), UsfError> {
        let right = x
            .checked_add(i64::from(width))
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: "overflow aritmético no eixo X da entidade".to_string(),
            })?;
        let bottom = y
            .checked_add(i64::from(height))
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: "overflow aritmético no eixo Y da entidade".to_string(),
            })?;
        if x < self.config.world_min_x
            || right > self.config.world_max_x
            || y < self.config.world_min_y
            || bottom > self.config.world_max_y
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "entidade fora dos limites do mundo ([{x}..{right}]x[{y}..{bottom}])"
                ),
            });
        }
        Ok(())
    }

    /// Insere uma entidade determinística no ECS após validar limites, dimensões e *asset*.
    pub fn spawn_entity(&mut self, spec: EntitySpec) -> Result<(), UsfError> {
        validate_non_empty_id("entity_id", &spec.entity_id, 64)?;
        if spec.width == 0 || spec.height == 0 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "entidade '{}' deve possuir dimensões positivas (width > 0 e height > 0)",
                    spec.entity_id
                ),
            });
        }
        if self.entities.contains_key(&spec.entity_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("entidade duplicada '{}'", spec.entity_id),
            });
        }
        if self.entities.len() >= self.config.max_entities {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "limite de entidades excedido ({} >= {})",
                    self.entities.len(),
                    self.config.max_entities
                ),
            });
        }
        if let Some(ref asset_id) = spec.asset_id {
            if !self.assets.contains_key(asset_id) {
                return Err(UsfError::ArtifactNotFound {
                    digest: asset_id.clone(),
                });
            }
        }
        self.check_entity_bounds(spec.x, spec.y, spec.width, spec.height)?;

        let state = EntityState {
            entity_id: spec.entity_id.clone(),
            x: spec.x,
            y: spec.y,
            vx: spec.vx,
            vy: spec.vy,
            width: spec.width,
            height: spec.height,
            asset_id: spec.asset_id,
        };
        self.entities.insert(spec.entity_id, state);
        self.last_collisions = self.detect_collisions()?;
        Ok(())
    }

    fn aabb_overlaps(a: &EntityState, b: &EntityState) -> Result<bool, UsfError> {
        let a_right =
            a.x.checked_add(i64::from(a.width))
                .ok_or_else(|| UsfError::PolicyDenied {
                    detail: "overflow de AABB em X".to_string(),
                })?;
        let a_bottom =
            a.y.checked_add(i64::from(a.height))
                .ok_or_else(|| UsfError::PolicyDenied {
                    detail: "overflow de AABB em Y".to_string(),
                })?;
        let b_right =
            b.x.checked_add(i64::from(b.width))
                .ok_or_else(|| UsfError::PolicyDenied {
                    detail: "overflow de AABB em X".to_string(),
                })?;
        let b_bottom =
            b.y.checked_add(i64::from(b.height))
                .ok_or_else(|| UsfError::PolicyDenied {
                    detail: "overflow de AABB em Y".to_string(),
                })?;
        Ok(a.x < b_right && a_right > b.x && a.y < b_bottom && a_bottom > b.y)
    }

    fn detect_collisions(&self) -> Result<Vec<CollisionPair>, UsfError> {
        let list: Vec<&EntityState> = self.entities.values().collect();
        let mut pairs = Vec::new();
        for i in 0..list.len() {
            for j in (i + 1)..list.len() {
                if Self::aabb_overlaps(list[i], list[j])? {
                    pairs.push(CollisionPair {
                        entity_a: list[i].entity_id.clone(),
                        entity_b: list[j].entity_id.clone(),
                    });
                }
            }
        }
        Ok(pairs)
    }

    /// Avança a simulação em `steps` passos fixos determinísticos (`fixed_dt_ms`).
    pub fn step_ticks(&mut self, steps: u64) -> Result<&[CollisionPair], UsfError> {
        if steps == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "steps deve ser >= 1".to_string(),
            });
        }
        let target_ticks =
            self.ticks_executed
                .checked_add(steps)
                .ok_or_else(|| UsfError::PolicyDenied {
                    detail: "overflow no contador de ticks da simulação".to_string(),
                })?;
        if target_ticks > self.config.max_ticks {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "orçamento de ticks excedido ({target_ticks} > {})",
                    self.config.max_ticks
                ),
            });
        }

        let dt = i64::from(self.config.fixed_dt_ms);
        for _ in 0..steps {
            let mut next_entities = BTreeMap::new();
            for (id, entity) in &self.entities {
                let dx = entity
                    .vx
                    .checked_mul(dt)
                    .ok_or_else(|| UsfError::PolicyDenied {
                        detail: format!("overflow de velocidade em X na entidade '{id}'"),
                    })?;
                let dy = entity
                    .vy
                    .checked_mul(dt)
                    .ok_or_else(|| UsfError::PolicyDenied {
                        detail: format!("overflow de velocidade em Y na entidade '{id}'"),
                    })?;
                let nx = entity
                    .x
                    .checked_add(dx)
                    .ok_or_else(|| UsfError::PolicyDenied {
                        detail: format!("overflow de posição X na entidade '{id}'"),
                    })?;
                let ny = entity
                    .y
                    .checked_add(dy)
                    .ok_or_else(|| UsfError::PolicyDenied {
                        detail: format!("overflow de posição Y na entidade '{id}'"),
                    })?;
                self.check_entity_bounds(nx, ny, entity.width, entity.height)?;

                let mut updated = entity.clone();
                updated.x = nx;
                updated.y = ny;
                next_entities.insert(id.clone(), updated);
            }
            self.entities = next_entities;
            self.ticks_executed += 1;
            self.last_collisions = self.detect_collisions()?;
            self.total_collisions = self
                .total_collisions
                .saturating_add(self.last_collisions.len());
        }

        Ok(&self.last_collisions)
    }

    pub fn entity(&self, entity_id: &str) -> Option<&EntityState> {
        self.entities.get(entity_id)
    }

    pub fn ticks_executed(&self) -> u64 {
        self.ticks_executed
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(GameEngineReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let state_digest = canonical_struct_digest(&GameStatePreimage {
            fixed_dt_ms: self.config.fixed_dt_ms,
            ticks_executed: self.ticks_executed,
            entities: &self.entities,
            assets: &self.assets,
            active_collisions: &self.last_collisions,
        })?;
        let receipt = GameEngineReceipt {
            lab_id: Self::LAB_ID.to_string(),
            fixed_dt_ms: self.config.fixed_dt_ms,
            ticks_executed: self.ticks_executed,
            max_ticks: self.config.max_ticks,
            entity_count: self.entities.len(),
            asset_count: self.assets.len(),
            collisions_detected: self.total_collisions,
            active_collisions: self.last_collisions.clone(),
            state_digest,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f9_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab05-game-engine-deterministic-loop",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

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

#[derive(Serialize)]
struct WindowManagerPreimage<'a> {
    screen_width: u32,
    screen_height: u32,
    windows: &'a BTreeMap<String, WindowState>,
    z_order: &'a [String],
    focused_window: &'a Option<String>,
}

/// Laboratório `LAB-16`: Window Manager determinístico com z-order e isolamento por `owner_lab_id`.
#[derive(Debug, Clone)]
pub struct Lab16WindowManager {
    config: WindowManagerConfig,
    windows: BTreeMap<String, WindowState>,
    z_order: Vec<String>,
    focused_window: Option<String>,
}

impl Lab16WindowManager {
    pub const LAB_ID: &'static str = "LAB-16";
    pub const COMPONENT_ID: &'static str = "usf.lab16.window-manager";

    pub fn new(config: WindowManagerConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, "Window Manager")?;
        if config.screen_width < 64
            || config.screen_height < 64
            || config.max_windows == 0
            || config.max_title_bytes == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "WindowManagerConfig inválido: tela >= 64x64 e limites > 0".to_string(),
            });
        }
        Ok(Self {
            config,
            windows: BTreeMap::new(),
            z_order: Vec::new(),
            focused_window: None,
        })
    }

    fn validate_rect(&self, rect: WindowRect) -> Result<(), UsfError> {
        if rect.width == 0 || rect.height == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "retângulo de janela deve possuir width > 0 e height > 0".to_string(),
            });
        }
        let right = rect
            .x
            .checked_add(rect.width)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: "overflow de coordenada horizontal na janela".to_string(),
            })?;
        let bottom = rect
            .y
            .checked_add(rect.height)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: "overflow de coordenada vertical na janela".to_string(),
            })?;
        if right > self.config.screen_width || bottom > self.config.screen_height {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "janela excede limites do viewport ({right}x{bottom} > {}x{})",
                    self.config.screen_width, self.config.screen_height
                ),
            });
        }
        Ok(())
    }

    fn check_owner(&self, window_id: &str, caller_lab_id: &str) -> Result<(), UsfError> {
        let Some(win) = self.windows.get(window_id) else {
            return Err(UsfError::SchemaValidation {
                detail: format!("janela '{window_id}' inexistente"),
            });
        };
        if win.owner_lab_id != caller_lab_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "isolamento de janela violado: '{caller_lab_id}' tentou operar janela '{window_id}' de '{}'",
                    win.owner_lab_id
                ),
            });
        }
        Ok(())
    }

    /// Abre uma nova janela isolada por `owner_lab_id` e a posiciona no topo do z-order.
    pub fn open_window(&mut self, spec: WindowSpec) -> Result<(), UsfError> {
        validate_non_empty_id("window_id", &spec.window_id, 64)?;
        if !is_valid_lab_id(&spec.owner_lab_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "owner_lab_id '{}' inválido: deve pertencer a LAB-01..LAB-25",
                    spec.owner_lab_id
                ),
            });
        }
        if spec.title.is_empty() || spec.title.len() > self.config.max_title_bytes {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "título de janela inválido: deve estar em 1..={} bytes",
                    self.config.max_title_bytes
                ),
            });
        }
        if spec.always_on_top {
            return Err(UsfError::PolicyDenied {
                detail:
                    "overlay always_on_top negado fail-closed para prevenir clickjacking/spoofing"
                        .to_string(),
            });
        }
        if self.windows.contains_key(&spec.window_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("janela duplicada '{}'", spec.window_id),
            });
        }
        if self.windows.len() >= self.config.max_windows {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "limite de janelas excedido ({} >= {})",
                    self.windows.len(),
                    self.config.max_windows
                ),
            });
        }
        self.validate_rect(spec.rect)?;

        let id = spec.window_id.clone();
        self.windows.insert(
            id.clone(),
            WindowState {
                window_id: spec.window_id,
                owner_lab_id: spec.owner_lab_id,
                title: spec.title,
                rect: spec.rect,
                visible: true,
            },
        );
        self.z_order.push(id.clone());
        self.focused_window = Some(id);
        Ok(())
    }

    /// Move o foco e eleva a janela ao topo do z-order, exigindo propriedade do `caller_lab_id`.
    pub fn focus_window(&mut self, window_id: &str, caller_lab_id: &str) -> Result<(), UsfError> {
        self.check_owner(window_id, caller_lab_id)?;
        self.z_order.retain(|id| id != window_id);
        self.z_order.push(window_id.to_string());
        self.focused_window = Some(window_id.to_string());
        Ok(())
    }

    /// Atualiza geometria da janela, exigindo propriedade do `caller_lab_id` e limites do viewport.
    pub fn set_window_rect(
        &mut self,
        window_id: &str,
        caller_lab_id: &str,
        rect: WindowRect,
    ) -> Result<(), UsfError> {
        self.check_owner(window_id, caller_lab_id)?;
        self.validate_rect(rect)?;
        if let Some(win) = self.windows.get_mut(window_id) {
            win.rect = rect;
        }
        Ok(())
    }

    /// Fecha a janela, exigindo propriedade do `caller_lab_id` e recomputando foco no topo do z-order.
    pub fn close_window(&mut self, window_id: &str, caller_lab_id: &str) -> Result<(), UsfError> {
        self.check_owner(window_id, caller_lab_id)?;
        self.windows.remove(window_id);
        self.z_order.retain(|id| id != window_id);
        if self.focused_window.as_deref() == Some(window_id) {
            self.focused_window = self.z_order.last().cloned();
        }
        Ok(())
    }

    /// Retorna o `window_id` mais alto no z-order que contém o ponto `(x, y)`.
    #[must_use]
    pub fn hit_test(&self, x: u32, y: u32) -> Option<&str> {
        for id in self.z_order.iter().rev() {
            if let Some(win) = self.windows.get(id) {
                if !win.visible {
                    continue;
                }
                let right = win.rect.x.saturating_add(win.rect.width);
                let bottom = win.rect.y.saturating_add(win.rect.height);
                if x >= win.rect.x && x < right && y >= win.rect.y && y < bottom {
                    return Some(win.window_id.as_str());
                }
            }
        }
        None
    }

    pub fn focused_window(&self) -> Option<&str> {
        self.focused_window.as_deref()
    }

    pub fn z_order(&self) -> &[String] {
        &self.z_order
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(WindowManagerReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let state_digest = canonical_struct_digest(&WindowManagerPreimage {
            screen_width: self.config.screen_width,
            screen_height: self.config.screen_height,
            windows: &self.windows,
            z_order: &self.z_order,
            focused_window: &self.focused_window,
        })?;
        let receipt = WindowManagerReceipt {
            lab_id: Self::LAB_ID.to_string(),
            screen_width: self.config.screen_width,
            screen_height: self.config.screen_height,
            window_count: self.windows.len(),
            focused_window: self.focused_window.clone(),
            z_order: self.z_order.clone(),
            isolation_enforced: true,
            state_digest,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f9_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab16-window-manager-isolation",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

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

#[derive(Serialize)]
struct GuiToolkitPreimage<'a> {
    viewport_width: u32,
    viewport_height: u32,
    events_processed: usize,
    focused_widget: &'a Option<String>,
    click_counts: &'a BTreeMap<String, u64>,
    text_buffers: &'a BTreeMap<String, String>,
    layout_boxes: &'a [LayoutBox],
}

/// Laboratório `LAB-17`: GUI Toolkit determinístico com árvore retida, layout e invariante `P7`.
#[derive(Debug, Clone)]
pub struct Lab17GuiToolkit {
    config: GuiToolkitConfig,
    widgets: BTreeMap<String, WidgetSpec>,
    children: BTreeMap<String, Vec<String>>,
    roots: Vec<String>,
    focused_widget: Option<String>,
    click_counts: BTreeMap<String, u64>,
    text_buffers: BTreeMap<String, String>,
    events_processed: usize,
}

impl Lab17GuiToolkit {
    pub const LAB_ID: &'static str = "LAB-17";
    pub const COMPONENT_ID: &'static str = "usf.lab17.gui-toolkit";

    pub fn new(config: GuiToolkitConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, "GUI Toolkit")?;
        if config.viewport_width < 64
            || config.viewport_height < 64
            || config.max_widgets == 0
            || config.max_tree_depth == 0
            || config.max_events_per_frame == 0
            || config.max_label_bytes == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "GuiToolkitConfig inválido: viewport >= 64x64 e limites > 0".to_string(),
            });
        }
        Ok(Self {
            config,
            widgets: BTreeMap::new(),
            children: BTreeMap::new(),
            roots: Vec::new(),
            focused_widget: None,
            click_counts: BTreeMap::new(),
            text_buffers: BTreeMap::new(),
            events_processed: 0,
        })
    }

    fn compute_depth(&self, parent_id: Option<&str>) -> Result<usize, UsfError> {
        let mut depth = 1usize;
        let mut cursor = parent_id;
        while let Some(pid) = cursor {
            let Some(parent) = self.widgets.get(pid) else {
                return Err(UsfError::SchemaValidation {
                    detail: format!("widget pai '{pid}' inexistente na árvore retida"),
                });
            };
            depth += 1;
            if depth > self.config.max_tree_depth {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "profundidade da árvore de widgets excede max_tree_depth ({depth} > {})",
                        self.config.max_tree_depth
                    ),
                });
            }
            cursor = parent.parent_id.as_deref();
        }
        Ok(depth)
    }

    /// Adiciona um widget à árvore retida após validar ID, pai, profundidade e orçamento.
    pub fn add_widget(&mut self, spec: WidgetSpec) -> Result<(), UsfError> {
        validate_non_empty_id("widget_id", &spec.widget_id, 64)?;
        if spec.width == 0 || spec.height == 0 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "widget '{}' deve possuir dimensões positivas (width > 0 e height > 0)",
                    spec.widget_id
                ),
            });
        }
        if spec.label.len() > self.config.max_label_bytes {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "rótulo do widget '{}' excede max_label_bytes ({} > {})",
                    spec.widget_id,
                    spec.label.len(),
                    self.config.max_label_bytes
                ),
            });
        }
        if self.widgets.contains_key(&spec.widget_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("widget duplicado '{}'", spec.widget_id),
            });
        }
        if self.widgets.len() >= self.config.max_widgets {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "limite de widgets excedido ({} >= {})",
                    self.widgets.len(),
                    self.config.max_widgets
                ),
            });
        }
        if let Some(ref pid) = spec.parent_id {
            if pid == &spec.widget_id {
                return Err(UsfError::SchemaValidation {
                    detail: format!("auto-referência proibida no widget '{}'", spec.widget_id),
                });
            }
            let Some(parent) = self.widgets.get(pid) else {
                return Err(UsfError::SchemaValidation {
                    detail: format!("widget pai '{pid}' não encontrado"),
                });
            };
            if parent.kind != WidgetKind::Container {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "widget pai '{pid}' deve ser Container para aceitar filhos (encontrado {:?})",
                        parent.kind
                    ),
                });
            }
        }
        let _depth = self.compute_depth(spec.parent_id.as_deref())?;

        let id = spec.widget_id.clone();
        if let Some(ref pid) = spec.parent_id {
            self.children
                .entry(pid.clone())
                .or_default()
                .push(id.clone());
        } else {
            self.roots.push(id.clone());
        }
        self.widgets.insert(id, spec);
        Ok(())
    }

    fn layout_subtree(
        &self,
        widget_id: &str,
        origin_x: u32,
        origin_y: u32,
        depth: usize,
        out: &mut Vec<LayoutBox>,
        max_depth: &mut usize,
    ) -> Result<(), UsfError> {
        let Some(spec) = self.widgets.get(widget_id) else {
            return Err(UsfError::SchemaValidation {
                detail: format!("widget '{widget_id}' ausente durante cálculo de layout"),
            });
        };
        let right = origin_x
            .checked_add(spec.width)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: format!("overflow horizontal de layout em '{widget_id}'"),
            })?;
        let bottom = origin_y
            .checked_add(spec.height)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: format!("overflow vertical de layout em '{widget_id}'"),
            })?;
        if right > self.config.viewport_width || bottom > self.config.viewport_height {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "layout do widget '{widget_id}' excede viewport ({right}x{bottom} > {}x{})",
                    self.config.viewport_width, self.config.viewport_height
                ),
            });
        }

        if depth > *max_depth {
            *max_depth = depth;
        }
        out.push(LayoutBox {
            widget_id: spec.widget_id.clone(),
            kind: spec.kind,
            x: origin_x,
            y: origin_y,
            width: spec.width,
            height: spec.height,
            depth,
        });

        if let Some(child_ids) = self.children.get(widget_id) {
            let child_x =
                origin_x
                    .checked_add(spec.padding)
                    .ok_or_else(|| UsfError::PolicyDenied {
                        detail: format!("overflow de padding X em '{widget_id}'"),
                    })?;
            let mut cursor_y =
                origin_y
                    .checked_add(spec.padding)
                    .ok_or_else(|| UsfError::PolicyDenied {
                        detail: format!("overflow de padding Y em '{widget_id}'"),
                    })?;
            for cid in child_ids {
                self.layout_subtree(cid, child_x, cursor_y, depth + 1, out, max_depth)?;
                if let Some(child_spec) = self.widgets.get(cid) {
                    cursor_y = cursor_y
                        .checked_add(child_spec.height)
                        .and_then(|v| v.checked_add(spec.padding))
                        .ok_or_else(|| UsfError::PolicyDenied {
                            detail: format!("overflow vertical acumulado em '{widget_id}'"),
                        })?;
                }
            }
        }
        Ok(())
    }

    /// Calcula o layout determinístico em coordenadas inteiras de toda a árvore retida.
    pub fn compute_layout(&self) -> Result<(Vec<LayoutBox>, usize), UsfError> {
        let mut boxes = Vec::with_capacity(self.widgets.len());
        let mut max_depth = 0usize;
        let mut cursor_y = 0u32;
        for root_id in &self.roots {
            self.layout_subtree(root_id, 0, cursor_y, 1, &mut boxes, &mut max_depth)?;
            if let Some(root_spec) = self.widgets.get(root_id) {
                cursor_y = cursor_y.checked_add(root_spec.height).ok_or_else(|| {
                    UsfError::PolicyDenied {
                        detail: "overflow vertical entre widgets raiz".to_string(),
                    }
                })?;
            }
        }
        Ok((boxes, max_depth))
    }

    /// Despacha um evento de UI respeitando orçamento de frame e o invariante `P7`
    /// (UI nunca possui autoridade de segurança/política).
    pub fn dispatch_event(&mut self, event: GuiEvent) -> Result<(), UsfError> {
        if self.events_processed >= self.config.max_events_per_frame {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "orçamento de eventos por frame excedido ({} >= {})",
                    self.events_processed, self.config.max_events_per_frame
                ),
            });
        }

        match event {
            GuiEvent::PrivilegedActionAttempt { requested_action } => {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "invariante P7 violado: GUI Toolkit não possui autoridade de segurança para '{requested_action}'"
                    ),
                });
            }
            GuiEvent::Click { widget_id } => {
                let Some(spec) = self.widgets.get(&widget_id) else {
                    return Err(UsfError::SchemaValidation {
                        detail: format!("widget '{widget_id}' inexistente para evento Click"),
                    });
                };
                if spec.kind != WidgetKind::Button {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "evento Click requer widget Button (recebido {:?} em '{widget_id}')",
                            spec.kind
                        ),
                    });
                }
                *self.click_counts.entry(widget_id.clone()).or_insert(0) += 1;
                self.focused_widget = Some(widget_id);
            }
            GuiEvent::Focus { widget_id } => {
                if !self.widgets.contains_key(&widget_id) {
                    return Err(UsfError::SchemaValidation {
                        detail: format!("widget '{widget_id}' inexistente para evento Focus"),
                    });
                }
                self.focused_widget = Some(widget_id);
            }
            GuiEvent::KeyInput { widget_id, text } => {
                let Some(spec) = self.widgets.get(&widget_id) else {
                    return Err(UsfError::SchemaValidation {
                        detail: format!("widget '{widget_id}' inexistente para evento KeyInput"),
                    });
                };
                if spec.kind != WidgetKind::TextInput {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "evento KeyInput requer widget TextInput (recebido {:?} em '{widget_id}')",
                            spec.kind
                        ),
                    });
                }
                if text.bytes().any(|b| b.is_ascii_control()) {
                    return Err(UsfError::SchemaValidation {
                        detail: "entrada de texto com caracteres de controle rejeitada fail-closed"
                            .to_string(),
                    });
                }
                let entry = self.text_buffers.entry(widget_id.clone()).or_default();
                if entry.len().saturating_add(text.len()) > self.config.max_label_bytes {
                    return Err(UsfError::PolicyDenied {
                        detail: format!(
                            "buffer de texto do widget '{widget_id}' excede max_label_bytes ({})",
                            self.config.max_label_bytes
                        ),
                    });
                }
                entry.push_str(&text);
                self.focused_widget = Some(widget_id);
            }
        }

        self.events_processed += 1;
        Ok(())
    }

    #[must_use]
    pub fn click_count(&self, widget_id: &str) -> u64 {
        self.click_counts.get(widget_id).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn text_buffer(&self, widget_id: &str) -> Option<&str> {
        self.text_buffers.get(widget_id).map(String::as_str)
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(GuiToolkitReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let (layout_boxes, max_depth_observed) = self.compute_layout()?;
        let state_digest = canonical_struct_digest(&GuiToolkitPreimage {
            viewport_width: self.config.viewport_width,
            viewport_height: self.config.viewport_height,
            events_processed: self.events_processed,
            focused_widget: &self.focused_widget,
            click_counts: &self.click_counts,
            text_buffers: &self.text_buffers,
            layout_boxes: &layout_boxes,
        })?;
        let receipt = GuiToolkitReceipt {
            lab_id: Self::LAB_ID.to_string(),
            viewport_width: self.config.viewport_width,
            viewport_height: self.config.viewport_height,
            widget_count: self.widgets.len(),
            max_depth_observed,
            events_processed: self.events_processed,
            focused_widget: self.focused_widget.clone(),
            ui_security_authority: false,
            layout_boxes,
            state_digest,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f9_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab17-gui-toolkit-layout-no-authority",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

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

// ============================================================================
// 4. LAB-08 (F9b / P7) — Contratos e Manifestos do Browser Restrito DOM/CSS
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
pub struct BrowserLayoutBox {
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
    pub layout_boxes: Vec<BrowserLayoutBox>,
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
        let manifest = Self::manifest(ucc_ref);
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
// 5. LAB-19 (F9b / P7) — Contratos e Manifestos do IDE Workbench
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

    pub fn compiler_input_port() -> PortContract {
        PortContract {
            schema_version: SCHEMA_PC_V1.to_string(),
            port_id: "compiler_bytecode_in".to_string(),
            direction: PortDirection::In,
            port_type: PORT_TYPE_BYTECODE_V1.to_string(),
            schema_ref: bytecode_schema_ref(),
            version_range: "^0.1.0".to_string(),
            transport_binding: Some(TransportBinding::InProcessIpc),
        }
    }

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
                Self::compiler_input_port(),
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
        let manifest = Self::manifest(ucc_ref);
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
