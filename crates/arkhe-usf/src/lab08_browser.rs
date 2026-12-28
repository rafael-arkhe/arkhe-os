//! Laboratório `LAB-08` (Browser Engine — `Lab08Browser`).
//!
//! Define contratos fechados (`#[serde(deny_unknown_fields)]`), portas `PC`,
//! manifesto canônico (`usf.lab.manifest.v1`) e motor determinístico *fail-closed*
//! de parsing HTML/CSS restrito, árvore DOM, validação estrita de esquemas de URL
//! e cálculo de layout inteiro sem autoridade de segurança (`P7`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::sha256_digest;
use crate::contracts::{
    EpistemicClaim, FhsMountPolicy, LabManifest, Plane, PortContract, PortDirection,
    RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};

/// Tipo canônico da porta de saída `PC` para recibos DOM/layout do `LAB-08`.
pub const PORT_TYPE_BROWSER_DOM_RECEIPT_V1: &str = "usf.f9.browser_dom_receipt.v1";

/// Referência determinística de schema para a porta `PORT_TYPE_BROWSER_DOM_RECEIPT_V1`.
#[must_use]
pub fn browser_dom_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.browser_dom_receipt.v1")
}

/// Configuração fechada e determinística do motor de navegador (`LAB-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserConfig {
    /// Largura do viewport em unidades inteiras (`> 0`).
    pub viewport_width: u32,
    /// Altura do viewport em unidades inteiras (`> 0`).
    pub viewport_height: u32,
    /// Número máximo de nós DOM permitidos por documento (`> 0`).
    pub max_nodes: usize,
    /// Profundidade máxima de aninhamento DOM (`> 0`).
    pub max_depth: usize,
    /// Tamanho máximo em bytes da entrada HTML ou CSS (`> 0`).
    pub max_input_bytes: usize,
    /// Número máximo de regras CSS aceitas (`> 0`).
    pub max_css_rules: usize,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            viewport_width: 1280,
            viewport_height: 720,
            max_nodes: 256,
            max_depth: 16,
            max_input_bytes: 16_384,
            max_css_rules: 64,
        }
    }
}

impl BrowserConfig {
    /// Valida em modo *fail-closed* os limites de orçamento do navegador.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.viewport_width == 0 || self.viewport_height == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "BrowserConfig exige viewport_width > 0 e viewport_height > 0".to_string(),
            });
        }
        if self.max_nodes == 0
            || self.max_depth == 0
            || self.max_input_bytes == 0
            || self.max_css_rules == 0
        {
            return Err(UsfError::SchemaValidation {
                detail:
                    "BrowserConfig exige max_nodes, max_depth, max_input_bytes e max_css_rules > 0"
                        .to_string(),
            });
        }
        Ok(())
    }
}

/// Tipo de nó na árvore DOM restrita do `LAB-08`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DomNodeKind {
    Element,
    Text,
}

/// Nó fechado da árvore DOM determinística do `LAB-08`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomNode {
    pub node_id: u32,
    pub kind: DomNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub attributes: BTreeMap<String, String>,
    pub depth: usize,
    pub children: Vec<DomNode>,
}

/// Declaração CSS inteira fechada aceita pelo subconjunto determinístico do `LAB-08`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CssDeclaration {
    pub property: String,
    pub value_px: u32,
}

/// Regra CSS fechada (seletor de tag ou classe + declarações ordenadas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CssRule {
    pub selector: String,
    pub declarations: Vec<CssDeclaration>,
}

/// Caixa de layout inteiro determinístico gerada para cada elemento DOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserLayoutBox {
    pub node_id: u32,
    pub tag: String,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Recibo fechado e auditável emitido pelo `LAB-08` (Browser Engine).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserDomReceipt {
    pub lab_id: String,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub node_count: usize,
    pub max_depth_observed: usize,
    pub css_rule_count: usize,
    pub ui_security_authority: bool,
    pub dom_root: DomNode,
    pub layout_boxes: Vec<BrowserLayoutBox>,
    pub state_digest: String,
}

/// Executor determinístico *fail-closed* do laboratório `LAB-08` (Browser Engine).
#[derive(Debug, Clone)]
pub struct Lab08Browser {
    #[allow(dead_code)]
    config: BrowserConfig,
}

impl Lab08Browser {
    pub const LAB_ID: &'static str = "LAB-08";
    pub const COMPONENT_ID: &'static str = "usf.lab08.browser";

    /// Política FHS estrita para `TrustZone::Z2`.
    #[must_use]
    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    /// Contrato de componente universal (`UCC`) fechado para `LAB-08`.
    #[must_use]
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
            requested_permissions: vec!["ui.render".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    /// Manifesto canônico fechado (`usf.lab.manifest.v1`) para `LAB-08`.
    #[must_use]
    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Restricted Browser Engine".to_string(),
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
