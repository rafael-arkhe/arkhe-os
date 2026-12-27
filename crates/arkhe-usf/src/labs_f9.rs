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

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crate::contracts::{
    check_port_compatibility, validate_lab_domain, ArtifactContract, CanonicalizationMode,
    EpistemicClaim, EvidenceContract, EvidenceScope, EvidenceVerdict, ExecutionScope,
    FhsMountPolicy, LabManifest, Plane, PortContract, PortDirection, RuntimeCycleSpec,
    TransportBinding, TrustZone, UniversalComponentContract, UsfError, SCHEMA_EVC_V1,
    SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::governance::{PolicyDecision, PolicyEngine, SettingsIntent};
use crate::lab06_compiler::Lab06ExprCompiler;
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
// 1. LAB-05 (F9 / P7) — Game Engine Determinístico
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

#[derive(Serialize)]
struct GameEngineStatePreimage<'a> {
    dt_ms: u64,
    ticks_executed: u64,
    entities: &'a BTreeMap<String, GameEntityState>,
    collisions: &'a [AabbCollision],
}

fn aabb_entities_overlap(a: &GameEntityState, b: &GameEntityState) -> Result<bool, UsfError> {
    let a_max_x =
        a.x.checked_add(a.width)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: format!("overflow de coordenada X na entidade '{}'", a.entity_id),
            })?;
    let a_max_y =
        a.y.checked_add(a.height)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: format!("overflow de coordenada Y na entidade '{}'", a.entity_id),
            })?;
    let b_max_x =
        b.x.checked_add(b.width)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: format!("overflow de coordenada X na entidade '{}'", b.entity_id),
            })?;
    let b_max_y =
        b.y.checked_add(b.height)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: format!("overflow de coordenada Y na entidade '{}'", b.entity_id),
            })?;

    Ok(a.x < b_max_x && a_max_x > b.x && a.y < b_max_y && a_max_y > b.y)
}

fn check_entity_within_world(
    cfg: &GameEngineConfig,
    entity_id: &str,
    x: i64,
    y: i64,
    width: i64,
    height: i64,
) -> Result<(), UsfError> {
    if width <= 0 || height <= 0 {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "entidade '{entity_id}' exige width > 0 e height > 0 (recebido {width}x{height})"
            ),
        });
    }
    let max_x = x.checked_add(width).ok_or_else(|| UsfError::PolicyDenied {
        detail: format!("overflow de coordenada X na entidade '{entity_id}'"),
    })?;
    let max_y = y
        .checked_add(height)
        .ok_or_else(|| UsfError::PolicyDenied {
            detail: format!("overflow de coordenada Y na entidade '{entity_id}'"),
        })?;
    if x < cfg.world_min_x
        || max_x > cfg.world_max_x
        || y < cfg.world_min_y
        || max_y > cfg.world_max_y
    {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "entidade '{entity_id}' fora dos limites do mundo ([{x}..{max_x}], [{y}..{max_y}])"
            ),
        });
    }
    Ok(())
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

    pub fn new(config: GameEngineConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        if config.dt_ms == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "GameEngineConfig.dt_ms == 0 rejeitado fail-closed".to_string(),
            });
        }
        if config.max_ticks == 0 || config.max_entities == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "GameEngineConfig exige max_ticks > 0 e max_entities > 0".to_string(),
            });
        }
        if config.world_min_x >= config.world_max_x || config.world_min_y >= config.world_max_y {
            return Err(UsfError::SchemaValidation {
                detail: "GameEngineConfig exige limites de mundo válidos (min < max)".to_string(),
            });
        }
        Ok(Self {
            config,
            ticks_executed: 0,
            entities: BTreeMap::new(),
            collisions: Vec::new(),
        })
    }

    pub fn spawn_entity(&mut self, spec: GameEntitySpec) -> Result<(), UsfError> {
        if spec.entity_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "entity_id não pode ser vazio".to_string(),
            });
        }
        if self.entities.contains_key(&spec.entity_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("entity_id duplicado: '{}'", spec.entity_id),
            });
        }
        if self.entities.len() >= self.config.max_entities {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "limite de entidades excedido ({} >= {})",
                    self.entities.len(),
                    self.config.max_entities
                ),
            });
        }
        check_entity_within_world(
            &self.config,
            &spec.entity_id,
            spec.x,
            spec.y,
            spec.width,
            spec.height,
        )?;
        self.entities.insert(
            spec.entity_id.clone(),
            GameEntityState {
                entity_id: spec.entity_id,
                x: spec.x,
                y: spec.y,
                vx: spec.vx,
                vy: spec.vy,
                width: spec.width,
                height: spec.height,
            },
        );
        Ok(())
    }

    pub fn step(&mut self, ticks: u64) -> Result<Vec<AabbCollision>, UsfError> {
        if ticks == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "número de ticks de simulação deve ser > 0".to_string(),
            });
        }
        let target_ticks = self.ticks_executed.checked_add(ticks).ok_or_else(|| {
            UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: "overflow no orçamento de ticks do LAB-05".to_string(),
            }
        })?;
        if target_ticks > self.config.max_ticks {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "orçamento de ticks excedido ({target_ticks} > {})",
                    self.config.max_ticks
                ),
            });
        }

        let dt = i64::try_from(self.config.dt_ms).map_err(|_| UsfError::SchemaValidation {
            detail: "dt_ms excede intervalo representável i64".to_string(),
        })?;

        let mut working_entities = self.entities.clone();
        let mut step_collisions = Vec::new();

        for tick in (self.ticks_executed + 1)..=target_ticks {
            for entity in working_entities.values_mut() {
                let dx = entity
                    .vx
                    .checked_mul(dt)
                    .ok_or_else(|| UsfError::ExecutionFailed {
                        detail: format!(
                            "overflow no deslocamento X da entidade '{}'",
                            entity.entity_id
                        ),
                    })?;
                let dy = entity
                    .vy
                    .checked_mul(dt)
                    .ok_or_else(|| UsfError::ExecutionFailed {
                        detail: format!(
                            "overflow no deslocamento Y da entidade '{}'",
                            entity.entity_id
                        ),
                    })?;
                let next_x = entity
                    .x
                    .checked_add(dx)
                    .ok_or_else(|| UsfError::ExecutionFailed {
                        detail: format!("overflow de posição X em '{}'", entity.entity_id),
                    })?;
                let next_y = entity
                    .y
                    .checked_add(dy)
                    .ok_or_else(|| UsfError::ExecutionFailed {
                        detail: format!("overflow de posição Y em '{}'", entity.entity_id),
                    })?;

                check_entity_within_world(
                    &self.config,
                    &entity.entity_id,
                    next_x,
                    next_y,
                    entity.width,
                    entity.height,
                )?;
                entity.x = next_x;
                entity.y = next_y;
            }

            let ordered: Vec<&GameEntityState> = working_entities.values().collect();
            for i in 0..ordered.len() {
                for j in (i + 1)..ordered.len() {
                    if aabb_entities_overlap(ordered[i], ordered[j])? {
                        step_collisions.push(AabbCollision {
                            tick,
                            entity_a: ordered[i].entity_id.clone(),
                            entity_b: ordered[j].entity_id.clone(),
                        });
                    }
                }
            }
        }

        self.entities = working_entities;
        self.ticks_executed = target_ticks;
        self.collisions.extend(step_collisions.iter().cloned());
        Ok(step_collisions)
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(GameEngineReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let state_digest = canonical_struct_digest(&GameEngineStatePreimage {
            dt_ms: self.config.dt_ms,
            ticks_executed: self.ticks_executed,
            entities: &self.entities,
            collisions: &self.collisions,
        })?;
        let receipt = GameEngineReceipt {
            dt_ms: self.config.dt_ms,
            ticks_executed: self.ticks_executed,
            max_ticks: self.config.max_ticks,
            entity_count: self.entities.len(),
            collisions_detected: self.collisions.len(),
            collisions: self.collisions.clone(),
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
            "chk-lab05-game-engine-deterministic-aabb",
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
        let manifest = Self::manifest(ucc_ref);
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
// 2. LAB-08 (F9 / P7) — Browser Restrito DOM/CSS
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

#[derive(Debug, Clone, Default)]
struct CssBoxRule {
    width: Option<u32>,
    height: Option<u32>,
}

fn is_valid_html_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_url_attribute_value(attr: &str, raw_value: &str) -> Result<(), UsfError> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: format!("atributo de URL '{attr}' não pode ser vazio"),
        });
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(UsfError::PolicyDenied {
            detail: format!("atributo de URL '{attr}' contém caracteres de controle proibidos"),
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("file:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
    {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "esquema de URL não autorizado em '{attr}': '{trimmed}' rejeitado fail-closed"
            ),
        });
    }

    if lower.starts_with("https://") || lower.starts_with("http://") {
        return Ok(());
    }

    if let Some(colon_idx) = lower.find(':') {
        let before_colon = &lower[..colon_idx];
        if !before_colon.contains('/') && !before_colon.contains('?') && !before_colon.contains('#')
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "esquema de URL '{before_colon}:' fora da allowlist em '{attr}' rejeitado fail-closed"
                ),
            });
        }
    }

    Ok(())
}

fn is_url_attribute(attr_name: &str) -> bool {
    matches!(
        attr_name,
        "href" | "src" | "action" | "formaction" | "poster" | "data"
    )
}

fn parse_restricted_css(css: &str) -> Result<BTreeMap<String, CssBoxRule>, UsfError> {
    let mut rules: BTreeMap<String, CssBoxRule> = BTreeMap::new();
    let lower_css = css.to_ascii_lowercase();
    if lower_css.contains("javascript:") || lower_css.contains("file://") {
        return Err(UsfError::PolicyDenied {
            detail: "CSS contém esquema de URL não autorizado (javascript:/file://)".to_string(),
        });
    }

    let mut rest = css.trim();
    while !rest.is_empty() {
        let Some((selector_raw, after_open)) = rest.split_once('{') else {
            return Err(UsfError::SchemaValidation {
                detail: "regra CSS malformada: '{' ausente".to_string(),
            });
        };
        let Some((body_raw, after_close)) = after_open.split_once('}') else {
            return Err(UsfError::SchemaValidation {
                detail: "regra CSS malformada: '}' ausente".to_string(),
            });
        };
        let selector = selector_raw.trim().to_ascii_lowercase();
        if !is_valid_html_ident(&selector) {
            return Err(UsfError::SchemaValidation {
                detail: format!("seletor CSS inválido: '{selector}'"),
            });
        }
        let entry = rules.entry(selector).or_default();
        for decl in body_raw.split(';') {
            let decl = decl.trim();
            if decl.is_empty() {
                continue;
            }
            let Some((prop_raw, val_raw)) = decl.split_once(':') else {
                return Err(UsfError::SchemaValidation {
                    detail: format!("declaração CSS malformada: '{decl}'"),
                });
            };
            let prop = prop_raw.trim().to_ascii_lowercase();
            let val_clean = val_raw.trim().trim_end_matches("px").trim();
            match prop.as_str() {
                "width" => {
                    let parsed =
                        val_clean
                            .parse::<u32>()
                            .map_err(|_| UsfError::SchemaValidation {
                                detail: format!("valor inválido de width em CSS: '{val_raw}'"),
                            })?;
                    if parsed == 0 {
                        return Err(UsfError::SchemaValidation {
                            detail: "CSS width deve ser > 0".to_string(),
                        });
                    }
                    entry.width = Some(parsed);
                }
                "height" => {
                    let parsed =
                        val_clean
                            .parse::<u32>()
                            .map_err(|_| UsfError::SchemaValidation {
                                detail: format!("valor inválido de height em CSS: '{val_raw}'"),
                            })?;
                    if parsed == 0 {
                        return Err(UsfError::SchemaValidation {
                            detail: "CSS height deve ser > 0".to_string(),
                        });
                    }
                    entry.height = Some(parsed);
                }
                _ => {}
            }
        }
        rest = after_close.trim();
    }
    Ok(rules)
}

fn parse_tag_attributes(raw_attrs: &str) -> Result<BTreeMap<String, String>, UsfError> {
    let mut attrs = BTreeMap::new();
    let bytes = raw_attrs.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = raw_attrs[name_start..i].to_ascii_lowercase();
        if !is_valid_html_ident(&name) {
            return Err(UsfError::SchemaValidation {
                detail: format!("nome de atributo HTML inválido: '{name}'"),
            });
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(UsfError::SchemaValidation {
                detail: format!("atributo HTML '{name}' sem valor explícito"),
            });
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            return Err(UsfError::SchemaValidation {
                detail: format!("valor do atributo HTML '{name}' deve estar entre aspas"),
            });
        }
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(UsfError::SchemaValidation {
                detail: format!("aspas não fechadas no atributo HTML '{name}'"),
            });
        }
        let value = raw_attrs[val_start..i].to_string();
        i += 1;

        if is_url_attribute(&name) {
            validate_url_attribute_value(&name, &value)?;
        }
        if name == "style" {
            let lower_style = value.to_ascii_lowercase();
            if lower_style.contains("javascript:") || lower_style.contains("file://") {
                return Err(UsfError::PolicyDenied {
                    detail: "atributo style contém esquema de URL não autorizado".to_string(),
                });
            }
        }
        if attrs.insert(name.clone(), value).is_some() {
            return Err(UsfError::SchemaValidation {
                detail: format!("atributo HTML duplicado: '{name}'"),
            });
        }
    }

    Ok(attrs)
}

fn compute_dom_layout(
    node: &DomNode,
    css: &BTreeMap<String, CssBoxRule>,
    x: u32,
    y: &mut u32,
    avail_width: u32,
    out: &mut Vec<LayoutBox>,
) -> u32 {
    let rule = css.get(&node.tag);
    let width = rule
        .and_then(|r| r.width)
        .unwrap_or(avail_width)
        .min(avail_width.max(1));
    let start_y = *y;
    let box_index = out.len();
    out.push(LayoutBox {
        node_id: node.node_id,
        tag: node.tag.clone(),
        x,
        y: start_y,
        width,
        height: 0,
    });

    let mut child_y = start_y;
    if !node.text.is_empty() {
        child_y = child_y.saturating_add(20);
    }
    let child_x = x.saturating_add(8);
    let child_avail = width.saturating_sub(16).max(1);
    for child in &node.children {
        let _ = compute_dom_layout(child, css, child_x, &mut child_y, child_avail, out);
    }

    let content_height = child_y.saturating_sub(start_y).max(24);
    let final_height = rule.and_then(|r| r.height).unwrap_or(content_height);
    out[box_index].height = final_height;
    *y = start_y.saturating_add(final_height);
    final_height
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

    pub fn new(config: BrowserConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        if config.max_dom_depth == 0
            || config.max_nodes == 0
            || config.max_input_bytes == 0
            || config.viewport_width == 0
            || config.viewport_height == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "BrowserConfig exige limites positivos e viewport > 0".to_string(),
            });
        }
        Ok(Self {
            config,
            root: None,
            layout_boxes: Vec::new(),
            css_rules_applied: 0,
            node_count: 0,
            max_observed_depth: 0,
        })
    }

    pub fn parse_and_layout(
        &mut self,
        html: &str,
        css: &str,
    ) -> Result<(DomNode, Vec<LayoutBox>), UsfError> {
        if html.len().saturating_add(css.len()) > self.config.max_input_bytes {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "entrada HTML+CSS excede max_input_bytes ({} > {})",
                    html.len().saturating_add(css.len()),
                    self.config.max_input_bytes
                ),
            });
        }
        let css_rules = parse_restricted_css(css)?;

        let bytes = html.as_bytes();
        let mut i = 0;
        let mut stack: Vec<DomNode> = Vec::new();
        let mut roots: Vec<DomNode> = Vec::new();
        let mut next_node_id: usize = 0;
        let mut max_observed_depth: usize = 0;

        while i < bytes.len() {
            if bytes[i] == b'<' {
                let Some(rel_end) = html[i + 1..].find('>') else {
                    return Err(UsfError::SchemaValidation {
                        detail: "tag HTML malformada: '>' ausente".to_string(),
                    });
                };
                let inner = html[i + 1..i + 1 + rel_end].trim();
                i += rel_end + 2;

                if inner.is_empty() || inner.contains('<') {
                    return Err(UsfError::SchemaValidation {
                        detail: format!("tag HTML malformada: '<{inner}>'"),
                    });
                }

                if let Some(closing_raw) = inner.strip_prefix('/') {
                    let closing_tag = closing_raw.trim().to_ascii_lowercase();
                    if !is_valid_html_ident(&closing_tag) {
                        return Err(UsfError::SchemaValidation {
                            detail: format!("tag de fechamento HTML inválida: '</{closing_tag}>'"),
                        });
                    }
                    let Some(completed) = stack.pop() else {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "tag de fechamento inesperada '</{closing_tag}>' sem abertura"
                            ),
                        });
                    };
                    if completed.tag != closing_tag {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "tag de fechamento divergente: esperado '</{}>', recebido '</{closing_tag}>'",
                                completed.tag
                            ),
                        });
                    }
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(completed);
                    } else {
                        roots.push(completed);
                    }
                } else {
                    let (body, self_closing) = match inner.strip_suffix('/') {
                        Some(stripped) => (stripped.trim(), true),
                        None => (inner, false),
                    };
                    let (tag_raw, attrs_raw) = match body.find(char::is_whitespace) {
                        Some(pos) => (&body[..pos], body[pos..].trim()),
                        None => (body, ""),
                    };
                    let tag = tag_raw.to_ascii_lowercase();
                    if !is_valid_html_ident(&tag) {
                        return Err(UsfError::SchemaValidation {
                            detail: format!("nome de tag HTML inválido: '{tag_raw}'"),
                        });
                    }
                    let depth = stack.len() + 1;
                    if depth > self.config.max_dom_depth {
                        return Err(UsfError::ResourceBudgetExceeded {
                            zone: TrustZone::Z2,
                            detail: format!(
                                "profundidade DOM excedeu o limite ({depth} > {})",
                                self.config.max_dom_depth
                            ),
                        });
                    }
                    if next_node_id >= self.config.max_nodes {
                        return Err(UsfError::ResourceBudgetExceeded {
                            zone: TrustZone::Z2,
                            detail: format!(
                                "quantidade de nós DOM excedeu o limite ({} >= {})",
                                next_node_id, self.config.max_nodes
                            ),
                        });
                    }
                    let attributes = parse_tag_attributes(attrs_raw)?;
                    let node = DomNode {
                        node_id: next_node_id,
                        tag,
                        attributes,
                        text: String::new(),
                        depth,
                        children: Vec::new(),
                    };
                    next_node_id += 1;
                    if depth > max_observed_depth {
                        max_observed_depth = depth;
                    }

                    if self_closing {
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(node);
                        } else {
                            roots.push(node);
                        }
                    } else {
                        stack.push(node);
                    }
                }
            } else {
                let text_end = html[i..].find('<').map_or(bytes.len(), |pos| i + pos);
                let text = html[i..text_end].trim();
                i = text_end;
                if !text.is_empty() {
                    let Some(current) = stack.last_mut() else {
                        return Err(UsfError::SchemaValidation {
                            detail: "texto fora de elemento raiz HTML rejeitado fail-closed"
                                .to_string(),
                        });
                    };
                    if !current.text.is_empty() {
                        current.text.push(' ');
                    }
                    current.text.push_str(text);
                }
            }
        }

        if let Some(unclosed) = stack.pop() {
            return Err(UsfError::SchemaValidation {
                detail: format!("tag HTML não fechada: '<{}>'", unclosed.tag),
            });
        }
        if roots.len() != 1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "documento HTML deve possuir exatamente 1 elemento raiz (encontrados {})",
                    roots.len()
                ),
            });
        }

        let root = roots.remove(0);
        let mut layout_boxes = Vec::new();
        let mut cursor_y = 0u32;
        let _ = compute_dom_layout(
            &root,
            &css_rules,
            0,
            &mut cursor_y,
            self.config.viewport_width,
            &mut layout_boxes,
        );

        self.root = Some(root.clone());
        self.layout_boxes = layout_boxes.clone();
        self.css_rules_applied = css_rules.len();
        self.node_count = next_node_id;
        self.max_observed_depth = max_observed_depth;

        Ok((root, layout_boxes))
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(BrowserDomReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let Some(ref root) = self.root else {
            return Err(UsfError::ExecutionFailed {
                detail: "nenhum documento DOM foi analisado antes do snapshot LAB-08".to_string(),
            });
        };
        let dom_digest = canonical_struct_digest(root)?;
        let layout_digest = canonical_struct_digest(&self.layout_boxes)?;
        let receipt = BrowserDomReceipt {
            node_count: self.node_count,
            max_observed_depth: self.max_observed_depth,
            css_rules_applied: self.css_rules_applied,
            layout_box_count: self.layout_boxes.len(),
            dom_digest,
            layout_digest,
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
            "chk-lab08-browser-dom-url-policy",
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
// 3. LAB-16 (F9 / P7) — Window Manager Isolado por TrustZone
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

fn window_rects_overlap(a: WindowRect, b: WindowRect) -> Result<bool, UsfError> {
    let a_max_x =
        a.x.checked_add(a.width)
            .ok_or_else(|| UsfError::SchemaValidation {
                detail: "overflow de geometria X em janela".to_string(),
            })?;
    let a_max_y =
        a.y.checked_add(a.height)
            .ok_or_else(|| UsfError::SchemaValidation {
                detail: "overflow de geometria Y em janela".to_string(),
            })?;
    let b_max_x =
        b.x.checked_add(b.width)
            .ok_or_else(|| UsfError::SchemaValidation {
                detail: "overflow de geometria X em janela".to_string(),
            })?;
    let b_max_y =
        b.y.checked_add(b.height)
            .ok_or_else(|| UsfError::SchemaValidation {
                detail: "overflow de geometria Y em janela".to_string(),
            })?;

    Ok(a.x < b_max_x && a_max_x > b.x && a.y < b_max_y && a_max_y > b.y)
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

    pub fn new(config: WindowManagerConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        if config.max_windows == 0 || config.screen_width <= 0 || config.screen_height <= 0 {
            return Err(UsfError::SchemaValidation {
                detail: "WindowManagerConfig exige max_windows > 0 e dimensões de tela positivas"
                    .to_string(),
            });
        }
        Ok(Self {
            config,
            windows: BTreeMap::new(),
        })
    }

    pub fn register_window(&mut self, spec: WindowSpec) -> Result<(), UsfError> {
        if spec.window_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "window_id não pode ser vazio".to_string(),
            });
        }
        if self.windows.contains_key(&spec.window_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("window_id duplicado: '{}'", spec.window_id),
            });
        }
        if self.windows.len() >= self.config.max_windows {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: spec.trust_zone,
                detail: format!(
                    "overflow de janelas ({} >= {})",
                    self.windows.len(),
                    self.config.max_windows
                ),
            });
        }
        if spec.rect.width <= 0 || spec.rect.height <= 0 || spec.rect.x < 0 || spec.rect.y < 0 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "geometria nula ou negativa rejeitada fail-closed para '{}': {:?}",
                    spec.window_id, spec.rect
                ),
            });
        }
        let max_x =
            spec.rect
                .x
                .checked_add(spec.rect.width)
                .ok_or_else(|| UsfError::SchemaValidation {
                    detail: format!("overflow de largura para janela '{}'", spec.window_id),
                })?;
        let max_y = spec.rect.y.checked_add(spec.rect.height).ok_or_else(|| {
            UsfError::SchemaValidation {
                detail: format!("overflow de altura para janela '{}'", spec.window_id),
            }
        })?;
        if max_x > self.config.screen_width || max_y > self.config.screen_height {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "janela '{}' excede os limites da tela ({}x{})",
                    spec.window_id, self.config.screen_width, self.config.screen_height
                ),
            });
        }

        for existing in self.windows.values() {
            if existing.trust_zone != spec.trust_zone
                && window_rects_overlap(existing.rect, spec.rect)?
            {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "sobreposição entre TrustZones incompatíveis bloqueada fail-closed: '{}' ({:?}) vs '{}' ({:?})",
                        spec.window_id, spec.trust_zone, existing.window_id, existing.trust_zone
                    ),
                });
            }
        }

        self.windows.insert(spec.window_id.clone(), spec);
        Ok(())
    }

    pub fn compose(&self) -> Result<Vec<CompositedWindow>, UsfError> {
        let mut list: Vec<CompositedWindow> = self
            .windows
            .values()
            .map(|w| CompositedWindow {
                window_id: w.window_id.clone(),
                trust_zone: w.trust_zone,
                z_index: w.z_index,
                rect: w.rect,
            })
            .collect();

        for i in 0..list.len() {
            for j in (i + 1)..list.len() {
                if list[i].trust_zone != list[j].trust_zone
                    && window_rects_overlap(list[i].rect, list[j].rect)?
                {
                    return Err(UsfError::PolicyDenied {
                        detail: format!(
                            "violação de isolamento de TrustZone na composição entre '{}' ({:?}) e '{}' ({:?})",
                            list[i].window_id,
                            list[i].trust_zone,
                            list[j].window_id,
                            list[j].trust_zone
                        ),
                    });
                }
            }
        }

        list.sort_by(|a, b| {
            a.z_index
                .cmp(&b.z_index)
                .then_with(|| a.window_id.cmp(&b.window_id))
        });
        Ok(list)
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(WindowManagerReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let composed = self.compose()?;
        let composition_digest = canonical_struct_digest(&composed)?;
        let z_order = composed.iter().map(|w| w.window_id.clone()).collect();
        let receipt = WindowManagerReceipt {
            window_count: composed.len(),
            max_windows: self.config.max_windows,
            zone_isolation_verified: true,
            z_order,
            composition_digest,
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
            "chk-lab16-window-manager-trustzone-isolation",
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
            requested_permissions: vec!["wm.compose".to_string(), "artifact.write".to_string()],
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
// 4. LAB-17 (F9 / P7) — GUI Toolkit Imutável sem Estado Global (USF-I01)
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

#[allow(clippy::too_many_arguments)]
fn build_widget_node(
    widget_id: &str,
    depth: usize,
    config: &GuiToolkitConfig,
    spec_map: &BTreeMap<&str, &WidgetSpec>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    max_observed_depth: &mut usize,
) -> Result<WidgetNode, UsfError> {
    if visiting.contains(widget_id) {
        return Err(UsfError::SchemaValidation {
            detail: format!("ciclo de widgets detectado envolvendo '{widget_id}'"),
        });
    }
    if visited.contains(widget_id) {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "widget '{widget_id}' referenciado por múltiplos pais (ciclo/alias proibido)"
            ),
        });
    }
    if depth > config.max_depth {
        return Err(UsfError::ResourceBudgetExceeded {
            zone: TrustZone::Z2,
            detail: format!(
                "profundidade da árvore de widgets excedeu o limite ({depth} > {})",
                config.max_depth
            ),
        });
    }
    if visited.len() >= config.max_widgets {
        return Err(UsfError::ResourceBudgetExceeded {
            zone: TrustZone::Z2,
            detail: format!(
                "quantidade de widgets excedeu o limite ({} >= {})",
                visited.len(),
                config.max_widgets
            ),
        });
    }

    let Some(spec) = spec_map.get(widget_id) else {
        return Err(UsfError::SchemaValidation {
            detail: format!("widget referenciado '{widget_id}' não encontrado na especificação"),
        });
    };
    if spec.width == 0 || spec.height == 0 {
        return Err(UsfError::SchemaValidation {
            detail: format!("widget '{widget_id}' exige width > 0 e height > 0"),
        });
    }

    visiting.insert(widget_id.to_string());
    visited.insert(widget_id.to_string());
    if depth > *max_observed_depth {
        *max_observed_depth = depth;
    }

    let mut children = Vec::with_capacity(spec.children.len());
    for child_id in &spec.children {
        children.push(build_widget_node(
            child_id,
            depth + 1,
            config,
            spec_map,
            visiting,
            visited,
            max_observed_depth,
        )?);
    }

    visiting.remove(widget_id);

    Ok(WidgetNode {
        widget_id: spec.widget_id.clone(),
        kind: spec.kind,
        label: spec.label.clone(),
        width: spec.width,
        height: spec.height,
        depth,
        children,
    })
}

fn layout_widget_tree(
    node: &WidgetNode,
    x: u32,
    y: &mut u32,
    viewport_width: u32,
    out: &mut Vec<WidgetLayoutBox>,
) {
    let width = node.width.min(viewport_width.max(1));
    let start_y = *y;
    let idx = out.len();
    out.push(WidgetLayoutBox {
        widget_id: node.widget_id.clone(),
        x,
        y: start_y,
        width,
        height: node.height,
    });

    let mut child_y = start_y;
    let child_x = x.saturating_add(4);
    let child_avail = width.saturating_sub(8).max(1);
    for child in &node.children {
        layout_widget_tree(child, child_x, &mut child_y, child_avail, out);
    }

    let children_span = child_y.saturating_sub(start_y);
    let final_height = node.height.max(children_span);
    out[idx].height = final_height;
    *y = start_y.saturating_add(final_height);
}

fn find_hit_path(
    node: &WidgetNode,
    boxes: &BTreeMap<&str, &WidgetLayoutBox>,
    x: u32,
    y: u32,
    path: &mut Vec<String>,
) -> bool {
    let Some(b) = boxes.get(node.widget_id.as_str()) else {
        return false;
    };
    let inside =
        x >= b.x && x < b.x.saturating_add(b.width) && y >= b.y && y < b.y.saturating_add(b.height);
    if !inside {
        return false;
    }

    for child in &node.children {
        if find_hit_path(child, boxes, x, y, path) {
            path.push(node.widget_id.clone());
            return true;
        }
    }
    path.push(node.widget_id.clone());
    true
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

    pub fn build_tree(
        config: GuiToolkitConfig,
        root_id: &str,
        specs: &[WidgetSpec],
    ) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        if config.max_depth == 0
            || config.max_widgets == 0
            || config.viewport_width == 0
            || config.viewport_height == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "GuiToolkitConfig exige limites e viewport positivos".to_string(),
            });
        }
        if specs.is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "especificação de widgets não pode ser vazia".to_string(),
            });
        }
        if specs.len() > config.max_widgets {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "quantidade de widgets excede max_widgets ({} > {})",
                    specs.len(),
                    config.max_widgets
                ),
            });
        }

        let mut spec_map: BTreeMap<&str, &WidgetSpec> = BTreeMap::new();
        for spec in specs {
            if spec.widget_id.trim().is_empty() {
                return Err(UsfError::SchemaValidation {
                    detail: "widget_id não pode ser vazio".to_string(),
                });
            }
            if spec_map.insert(spec.widget_id.as_str(), spec).is_some() {
                return Err(UsfError::SchemaValidation {
                    detail: format!("widget_id duplicado: '{}'", spec.widget_id),
                });
            }
        }

        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut max_observed_depth = 0usize;
        let root = build_widget_node(
            root_id,
            1,
            &config,
            &spec_map,
            &mut visiting,
            &mut visited,
            &mut max_observed_depth,
        )?;

        let mut layout = Vec::with_capacity(visited.len());
        let mut cursor_y = 0u32;
        layout_widget_tree(&root, 0, &mut cursor_y, config.viewport_width, &mut layout);

        Ok(Self {
            config,
            root,
            layout,
            widget_count: visited.len(),
            max_observed_depth,
            dispatched_events: 0,
        })
    }

    /// Despacha um evento de forma puramente funcional sobre a árvore imutável,
    /// retornando uma nova instância sem mutar estado global (`USF-I01`).
    #[must_use]
    pub fn dispatch_event(&self, event: &WidgetEvent) -> (Self, WidgetEventResult) {
        let boxes: BTreeMap<&str, &WidgetLayoutBox> = self
            .layout
            .iter()
            .map(|b| (b.widget_id.as_str(), b))
            .collect();
        let mut path = Vec::new();
        let hit = find_hit_path(&self.root, &boxes, event.x, event.y, &mut path);
        let target_widget_id = if hit { path.first().cloned() } else { None };
        let result = WidgetEventResult {
            target_widget_id,
            propagation_path: path,
            handled: hit,
        };
        let mut next = self.clone();
        next.dispatched_events = next.dispatched_events.saturating_add(1);
        (next, result)
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(GuiToolkitReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let tree_digest = canonical_struct_digest(&self.root)?;
        let layout_digest = canonical_struct_digest(&self.layout)?;
        let receipt = GuiToolkitReceipt {
            widget_count: self.widget_count,
            max_observed_depth: self.max_observed_depth,
            stateless_verified: true,
            dispatched_events: self.dispatched_events,
            tree_digest,
            layout_digest,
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
            "chk-lab17-gui-toolkit-immutable-usf-i01",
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
            requested_permissions: vec!["gui.layout".to_string(), "artifact.write".to_string()],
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
// 5. LAB-19 (F9 / P7) — IDE Workbench com Portas PC e SettingsIntent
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

#[derive(Serialize)]
struct IdeWorkbenchStatePreimage<'a> {
    compilations_run: usize,
    diagnostics: &'a [IdeDiagnostic],
    last_bytecode_digest: &'a Option<String>,
    applied_settings: &'a BTreeMap<String, String>,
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

    pub fn new(config: IdeWorkbenchConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        if config.max_source_bytes == 0 || config.max_diagnostics == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "IdeWorkbenchConfig exige max_source_bytes > 0 e max_diagnostics > 0"
                    .to_string(),
            });
        }
        Ok(Self {
            config,
            compilations_run: 0,
            diagnostics: Vec::new(),
            last_bytecode_digest: None,
            applied_settings: BTreeMap::new(),
        })
    }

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

    /// Executa compilação determinística via `Lab06Compiler` após validar compatibilidade
    /// explícita de porta `PC` (`USF-PC-COMPAT`) e registra diagnósticos no Workbench `P7`.
    pub fn compile_via_compiler_port(
        &mut self,
        source: &str,
        compiler_out_port: &PortContract,
        policy_allowed: bool,
    ) -> Result<IdeCompileReport, UsfError> {
        let in_port = Self::compiler_input_port();
        check_port_compatibility(compiler_out_port, &in_port, policy_allowed)?;

        if source.len() > self.config.max_source_bytes {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: self.config.trust_zone,
                detail: format!(
                    "código-fonte excede max_source_bytes ({} > {})",
                    source.len(),
                    self.config.max_source_bytes
                ),
            });
        }
        if self.diagnostics.len() >= self.config.max_diagnostics {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: self.config.trust_zone,
                detail: format!(
                    "limite de diagnósticos do Workbench excedido ({} >= {})",
                    self.diagnostics.len(),
                    self.config.max_diagnostics
                ),
            });
        }

        let source_digest = sha256_digest(source.as_bytes());
        self.compilations_run = self.compilations_run.saturating_add(1);

        match Lab06ExprCompiler::compile(source) {
            Ok(program) => {
                let bytecode_digest = canonical_struct_digest(&program)?;
                let diag = IdeDiagnostic {
                    code: "IDE-COMPILE-OK".to_string(),
                    severity: IdeDiagnosticSeverity::Info,
                    message: format!(
                        "compilação determinística concluída ({} instruções)",
                        program.instructions.len()
                    ),
                };
                self.diagnostics.push(diag.clone());
                self.last_bytecode_digest = Some(bytecode_digest.clone());
                Ok(IdeCompileReport {
                    source_digest,
                    bytecode_digest: Some(bytecode_digest),
                    instruction_count: program.instructions.len(),
                    diagnostics: vec![diag],
                    compiled_ok: true,
                })
            }
            Err(err) => {
                let diag = IdeDiagnostic {
                    code: "IDE-COMPILE-ERR".to_string(),
                    severity: IdeDiagnosticSeverity::Error,
                    message: err.to_string(),
                };
                self.diagnostics.push(diag.clone());
                Ok(IdeCompileReport {
                    source_digest,
                    bytecode_digest: None,
                    instruction_count: 0,
                    diagnostics: vec![diag],
                    compiled_ok: false,
                })
            }
        }
    }

    /// Emite um `SettingsIntent` obrigatório para mutação de configuração no Workbench `P7`
    /// (`USF-I15` / `TH-12`), sem alterar o estado diretamente.
    pub fn propose_setting_change(
        &self,
        actor_identity: &str,
        setting_key: &str,
        new_value: &str,
        scope: ExecutionScope,
    ) -> Result<SettingsIntent, UsfError> {
        if actor_identity.trim().is_empty() || setting_key.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "SettingsIntent exige actor_identity e setting_key não vazios".to_string(),
            });
        }
        Ok(SettingsIntent {
            actor_identity: actor_identity.to_string(),
            setting_key: setting_key.to_string(),
            new_value: new_value.to_string(),
            trust_zone: self.config.trust_zone,
            scope,
        })
    }

    /// Aplica uma mutação de configuração somente após verificação *fail-closed* no `PolicyEngine`
    /// via `apply_settings_intent` (`USF-I15` / `TH-12`).
    pub fn apply_setting_change(
        &mut self,
        policy: &mut PolicyEngine,
        intent: &SettingsIntent,
        decision: Option<&PolicyDecision>,
    ) -> Result<(), UsfError> {
        policy.apply_settings_intent(intent, decision)?;
        self.applied_settings
            .insert(intent.setting_key.clone(), intent.new_value.clone());
        Ok(())
    }

    /// Qualquer tentativa de mutação direta de configuração sem `SettingsIntent` + `PolicyEngine`
    /// é rejeitada *fail-closed* (`USF-I15` / `TH-12`).
    pub fn attempt_direct_setting_mutation(
        &mut self,
        setting_key: &str,
        _new_value: &str,
    ) -> Result<(), UsfError> {
        Err(UsfError::PolicyDenied {
            detail: format!(
                "mutação direta de configuração '{setting_key}' no LAB-19 (P7) bloqueada fail-closed: emita SettingsIntent e submeta ao PolicyEngine (USF-I15 / TH-12)"
            ),
        })
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(IdeWorkbenchReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let state_digest = canonical_struct_digest(&IdeWorkbenchStatePreimage {
            compilations_run: self.compilations_run,
            diagnostics: &self.diagnostics,
            last_bytecode_digest: &self.last_bytecode_digest,
            applied_settings: &self.applied_settings,
        })?;
        let receipt = IdeWorkbenchReceipt {
            plane: Plane::P7,
            compilations_run: self.compilations_run,
            diagnostics_count: self.diagnostics.len(),
            applied_settings_count: self.applied_settings.len(),
            settings_intent_enforced: true,
            last_bytecode_digest: self.last_bytecode_digest.clone(),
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
            "chk-lab19-ide-workbench-pc-settings-intent",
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
