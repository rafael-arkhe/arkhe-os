//! Laboratório `LAB-08` (Browser Engine — `Lab08Browser`).
//!
//! Define contratos fechados (`#[serde(deny_unknown_fields)]`), portas `PC`,
//! manifesto canônico (`usf.lab.manifest.v1`) e motor determinístico *fail-closed*
//! de parsing HTML/CSS restrito, árvore DOM, validação estrita de esquemas de URL
//! e cálculo de layout inteiro sem autoridade de segurança (`P7`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crate::contracts::{
    validate_lab_domain, ArtifactContract, CanonicalizationMode, EpistemicClaim, EvidenceContract,
    FhsMountPolicy, LabManifest, Plane, PortContract, PortDirection, RuntimeCycleSpec,
    TransportBinding, TrustZone, UniversalComponentContract, UsfError, SCHEMA_LAB_MANIFEST_V1,
    SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::labs_f9::build_f9_evidence;
use crate::store::ArtifactStore;

/// Tipo canônico da porta de saída `PC` para recibos DOM/layout do `LAB-08`.
pub const PORT_TYPE_BROWSER_DOM_RECEIPT_V1: &str = "usf.f9.browser_dom_receipt.v1";

/// Referência determinística de schema para a porta `PORT_TYPE_BROWSER_DOM_RECEIPT_V1`.
#[must_use]
pub fn browser_dom_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.browser_dom_receipt.v1")
}

const ALLOWED_HTML_TAGS: &[&str] = &[
    "html", "body", "div", "section", "p", "h1", "h2", "span", "a", "ul", "li",
];

const FORBIDDEN_SECURITY_TAGS: &[&str] = &[
    "script", "iframe", "object", "embed", "style", "svg", "form", "input", "link", "meta", "base",
];

const ALLOWED_HTML_ATTRS: &[&str] = &["id", "class", "href", "title"];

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

#[derive(Serialize)]
struct BrowserStatePreimage<'a> {
    viewport_width: u32,
    viewport_height: u32,
    node_count: usize,
    max_depth_observed: usize,
    css_rule_count: usize,
    dom_root: &'a DomNode,
    layout_boxes: &'a [BrowserLayoutBox],
}

/// Valida um atributo `href` em modo *fail-closed*, permitindo apenas `https://`, `http://`
/// ou caminhos relativos seguros (bloqueando `javascript:`, `file://`, `data:`, `vbscript:`,
/// `blob:` e URLs protocol-relative `//`).
pub fn validate_safe_url(raw_url: &str) -> Result<(), UsfError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: "URL em atributo href não pode ser vazia".to_string(),
        });
    }
    if raw_url.bytes().any(|b| b.is_ascii_control()) {
        return Err(UsfError::PolicyDenied {
            detail: "URL com caracteres de controle rejeitada fail-closed (LAB-08)".to_string(),
        });
    }
    if trimmed.starts_with("//") {
        return Err(UsfError::PolicyDenied {
            detail: format!("URL protocol-relative '{trimmed}' bloqueada fail-closed (LAB-08)"),
        });
    }

    // Normaliza removendo espaços internos para impedir evasão como "java script:".
    let compact_lower: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    let scheme_end = compact_lower.find(':');
    let path_delim = compact_lower.find(['/', '?', '#']);
    if let Some(colon_pos) = scheme_end {
        let has_scheme = path_delim.is_none_or(|delim| colon_pos < delim);
        if has_scheme {
            let scheme = &compact_lower[..colon_pos];
            if (scheme == "http" || scheme == "https")
                && compact_lower[colon_pos + 1..].starts_with("//")
            {
                return Ok(());
            }
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "esquema de URL não autorizado '{scheme}:' rejeitado fail-closed (LAB-08)"
                ),
            });
        }
    }

    Ok(())
}

fn find_tag_end(slice: &str) -> Option<usize> {
    let bytes = slice.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn is_valid_ident(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_attributes(raw_attrs: &str) -> Result<BTreeMap<String, String>, UsfError> {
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
        if !is_valid_ident(&name) {
            return Err(UsfError::SchemaValidation {
                detail: format!("nome de atributo HTML inválido: '{name}'"),
            });
        }
        if name.starts_with("on") || name == "style" {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "atributo HTML inseguro '{name}' (handler inline/style) bloqueado fail-closed"
                ),
            });
        }
        if !ALLOWED_HTML_ATTRS.contains(&name.as_str()) {
            return Err(UsfError::SchemaValidation {
                detail: format!("atributo HTML não permitido na allowlist fechada: '{name}'"),
            });
        }

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(UsfError::SchemaValidation {
                detail: format!("atributo HTML '{name}' sem '='"),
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

        if name == "href" {
            validate_safe_url(&value)?;
        }
        if attrs.insert(name.clone(), value).is_some() {
            return Err(UsfError::SchemaValidation {
                detail: format!("atributo HTML duplicado '{name}' rejeitado fail-closed"),
            });
        }
    }

    Ok(attrs)
}

/// Executor determinístico *fail-closed* do laboratório `LAB-08` (Browser Engine).
#[derive(Debug, Clone)]
pub struct Lab08Browser {
    config: BrowserConfig,
}

impl Lab08Browser {
    pub const LAB_ID: &'static str = "LAB-08";
    pub const COMPONENT_ID: &'static str = "usf.lab08.browser";
    pub const CANONICAL_DOMAIN: &'static str = "Browser";

    /// Cria um novo motor `LAB-08` validando a configuração em modo *fail-closed*.
    pub fn new(config: BrowserConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        config.validate()?;
        Ok(Self { config })
    }

    /// Retorna a configuração fechada ativa.
    #[must_use]
    pub const fn config(&self) -> BrowserConfig {
        self.config
    }

    /// Executa o parser HTML restrito e determinístico, retornando `(dom_root, node_count, max_depth)`.
    pub fn parse_html(&self, html: &str) -> Result<(DomNode, usize, usize), UsfError> {
        if html.len() > self.config.max_input_bytes {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "entrada HTML ({} bytes) excede max_input_bytes ({})",
                    html.len(),
                    self.config.max_input_bytes
                ),
            });
        }
        if html.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "documento HTML vazio rejeitado fail-closed".to_string(),
            });
        }

        let bytes = html.as_bytes();
        let mut pos = 0;
        let mut next_node_id: u32 = 1;
        let mut node_count: usize = 0;
        let mut max_depth_observed: usize = 0;
        let mut stack: Vec<DomNode> = Vec::new();
        let mut root: Option<DomNode> = None;

        while pos < bytes.len() {
            if bytes[pos] == b'<' {
                let Some(rel_end) = find_tag_end(&html[pos + 1..]) else {
                    return Err(UsfError::SchemaValidation {
                        detail: "tag HTML malformada: '>' ausente".to_string(),
                    });
                };
                let tag_body = html[pos + 1..pos + 1 + rel_end].trim();
                pos += rel_end + 2;

                if tag_body.is_empty() {
                    return Err(UsfError::SchemaValidation {
                        detail: "tag HTML vazia '<>' rejeitada fail-closed".to_string(),
                    });
                }
                if tag_body.starts_with('!') || tag_body.starts_with('?') {
                    return Err(UsfError::SchemaValidation {
                        detail:
                            "diretivas/comentários HTML não são permitidos no subconjunto restrito"
                                .to_string(),
                    });
                }

                if let Some(close_raw) = tag_body.strip_prefix('/') {
                    let close_tag = close_raw.trim().to_ascii_lowercase();
                    let Some(completed) = stack.pop() else {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "tag de fechamento '</{close_tag}>' sem abertura correspondente"
                            ),
                        });
                    };
                    if completed.tag.as_deref() != Some(close_tag.as_str()) {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "tag de fechamento incompatível: esperado '</{}>', recebido '</{close_tag}>'",
                                completed.tag.as_deref().unwrap_or("")
                            ),
                        });
                    }
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(completed);
                    } else if root.is_none() {
                        root = Some(completed);
                    } else {
                        return Err(UsfError::SchemaValidation {
                            detail: "documento HTML deve possuir exatamente um elemento raiz"
                                .to_string(),
                        });
                    }
                } else {
                    if root.is_some() && stack.is_empty() {
                        return Err(UsfError::SchemaValidation {
                            detail: "conteúdo extra após fechamento do elemento raiz HTML"
                                .to_string(),
                        });
                    }
                    let (inner, self_closing) = match tag_body.strip_suffix('/') {
                        Some(stripped) => (stripped.trim(), true),
                        None => (tag_body, false),
                    };
                    let mut split_idx = inner.len();
                    for (idx, ch) in inner.char_indices() {
                        if ch.is_ascii_whitespace() {
                            split_idx = idx;
                            break;
                        }
                    }
                    let tag_name = inner[..split_idx].to_ascii_lowercase();
                    let attr_slice = inner[split_idx..].trim();

                    if FORBIDDEN_SECURITY_TAGS.contains(&tag_name.as_str()) {
                        return Err(UsfError::PolicyDenied {
                            detail: format!(
                                "tag HTML insegura '<{tag_name}>' bloqueada fail-closed (LAB-08)"
                            ),
                        });
                    }
                    if !ALLOWED_HTML_TAGS.contains(&tag_name.as_str()) {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "tag HTML '<{tag_name}>' fora da allowlist fechada do LAB-08"
                            ),
                        });
                    }

                    let depth = stack.len() + 1;
                    if depth > self.config.max_depth {
                        return Err(UsfError::ResourceBudgetExceeded {
                            zone: TrustZone::Z2,
                            detail: format!(
                                "profundidade DOM ({depth}) excede max_depth ({})",
                                self.config.max_depth
                            ),
                        });
                    }
                    node_count += 1;
                    if node_count > self.config.max_nodes {
                        return Err(UsfError::ResourceBudgetExceeded {
                            zone: TrustZone::Z2,
                            detail: format!(
                                "número de nós DOM ({node_count}) excede max_nodes ({})",
                                self.config.max_nodes
                            ),
                        });
                    }
                    if depth > max_depth_observed {
                        max_depth_observed = depth;
                    }

                    let attributes = parse_attributes(attr_slice)?;
                    let node = DomNode {
                        node_id: next_node_id,
                        kind: DomNodeKind::Element,
                        tag: Some(tag_name),
                        text: None,
                        attributes,
                        depth,
                        children: Vec::new(),
                    };
                    next_node_id += 1;

                    if self_closing {
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(node);
                        } else if root.is_none() {
                            root = Some(node);
                        } else {
                            return Err(UsfError::SchemaValidation {
                                detail: "documento HTML deve possuir exatamente um elemento raiz"
                                    .to_string(),
                            });
                        }
                    } else {
                        stack.push(node);
                    }
                }
            } else {
                let next_lt = html[pos..]
                    .find('<')
                    .map_or(bytes.len(), |offset| pos + offset);
                let text = html[pos..next_lt].trim();
                pos = next_lt;
                if text.is_empty() {
                    continue;
                }
                let Some(parent) = stack.last_mut() else {
                    return Err(UsfError::SchemaValidation {
                        detail: "texto solto fora do elemento raiz HTML rejeitado fail-closed"
                            .to_string(),
                    });
                };
                let depth = parent.depth + 1;
                if depth > self.config.max_depth {
                    return Err(UsfError::ResourceBudgetExceeded {
                        zone: TrustZone::Z2,
                        detail: format!(
                            "profundidade DOM de nó de texto ({depth}) excede max_depth ({})",
                            self.config.max_depth
                        ),
                    });
                }
                node_count += 1;
                if node_count > self.config.max_nodes {
                    return Err(UsfError::ResourceBudgetExceeded {
                        zone: TrustZone::Z2,
                        detail: format!(
                            "número de nós DOM ({node_count}) excede max_nodes ({})",
                            self.config.max_nodes
                        ),
                    });
                }
                if depth > max_depth_observed {
                    max_depth_observed = depth;
                }
                parent.children.push(DomNode {
                    node_id: next_node_id,
                    kind: DomNodeKind::Text,
                    tag: None,
                    text: Some(text.to_string()),
                    attributes: BTreeMap::new(),
                    depth,
                    children: Vec::new(),
                });
                next_node_id += 1;
            }
        }

        if let Some(unclosed) = stack.pop() {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "tag HTML '<{}>' não foi fechada antes do fim do documento",
                    unclosed.tag.as_deref().unwrap_or("")
                ),
            });
        }

        let dom_root = root.ok_or_else(|| UsfError::SchemaValidation {
            detail: "nenhum elemento raiz HTML encontrado".to_string(),
        })?;
        Ok((dom_root, node_count, max_depth_observed))
    }

    /// Executa o parser CSS restrito e determinístico (apenas propriedades inteiras seguras).
    pub fn parse_css(&self, css: &str) -> Result<Vec<CssRule>, UsfError> {
        if css.len() > self.config.max_input_bytes {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "entrada CSS ({} bytes) excede max_input_bytes ({})",
                    css.len(),
                    self.config.max_input_bytes
                ),
            });
        }
        let lower = css.to_ascii_lowercase();
        for forbidden in ["@import", "url(", "expression(", "javascript:"] {
            if lower.contains(forbidden) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "construção CSS insegura '{forbidden}' bloqueada fail-closed (LAB-08)"
                    ),
                });
            }
        }

        let mut rules = Vec::new();
        let mut rest = css.trim();

        while !rest.is_empty() {
            let Some(open_brace) = rest.find('{') else {
                return Err(UsfError::SchemaValidation {
                    detail: "regra CSS malformada: '{' ausente".to_string(),
                });
            };
            let selector = rest[..open_brace].trim().to_ascii_lowercase();
            let after_open = &rest[open_brace + 1..];
            let Some(close_brace) = after_open.find('}') else {
                return Err(UsfError::SchemaValidation {
                    detail: format!("regra CSS '{selector}' malformada: '}}' ausente"),
                });
            };
            let body = after_open[..close_brace].trim();
            rest = after_open[close_brace + 1..].trim();

            let valid_selector = if let Some(cls) = selector.strip_prefix('.') {
                is_valid_ident(cls)
            } else {
                ALLOWED_HTML_TAGS.contains(&selector.as_str())
            };
            if !valid_selector {
                return Err(UsfError::SchemaValidation {
                    detail: format!("seletor CSS inválido ou não permitido: '{selector}'"),
                });
            }

            let mut decl_map = BTreeMap::new();
            for raw_decl in body.split(';') {
                let trimmed = raw_decl.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some((raw_prop, raw_val)) = trimmed.split_once(':') else {
                    return Err(UsfError::SchemaValidation {
                        detail: format!("declaração CSS malformada: '{trimmed}'"),
                    });
                };
                let prop = raw_prop.trim().to_ascii_lowercase();
                if !matches!(prop.as_str(), "width" | "height" | "padding" | "margin") {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "propriedade CSS '{prop}' fora do subconjunto inteiro permitido"
                        ),
                    });
                }
                let val_str = raw_val.trim().trim_end_matches("px").trim();
                let value_px = val_str
                    .parse::<u32>()
                    .map_err(|_| UsfError::SchemaValidation {
                        detail: format!(
                            "valor CSS inteiro inválido para '{prop}': '{}'",
                            raw_val.trim()
                        ),
                    })?;
                decl_map.insert(prop, value_px);
            }

            rules.push(CssRule {
                selector,
                declarations: decl_map
                    .into_iter()
                    .map(|(property, value_px)| CssDeclaration { property, value_px })
                    .collect(),
            });

            if rules.len() > self.config.max_css_rules {
                return Err(UsfError::ResourceBudgetExceeded {
                    zone: TrustZone::Z2,
                    detail: format!(
                        "número de regras CSS ({}) excede max_css_rules ({})",
                        rules.len(),
                        self.config.max_css_rules
                    ),
                });
            }
        }

        Ok(rules)
    }

    /// Calcula caixas de layout inteiras e determinísticas para todos os elementos DOM.
    #[must_use]
    pub fn compute_layout(&self, root: &DomNode, rules: &[CssRule]) -> Vec<BrowserLayoutBox> {
        let mut boxes = Vec::new();
        let mut cursor_y = 0_u32;
        self.layout_node(
            root,
            rules,
            0,
            &mut cursor_y,
            self.config.viewport_width,
            &mut boxes,
        );
        boxes
    }

    fn layout_node(
        &self,
        node: &DomNode,
        rules: &[CssRule],
        origin_x: u32,
        cursor_y: &mut u32,
        available_width: u32,
        out: &mut Vec<BrowserLayoutBox>,
    ) {
        if node.kind != DomNodeKind::Element {
            return;
        }
        let tag = node.tag.as_deref().unwrap_or("");
        let class_selector = node
            .attributes
            .get("class")
            .map(|c| format!(".{}", c.to_ascii_lowercase()));

        let mut width_override = None;
        let mut height_override = None;
        let mut padding = 0_u32;
        let mut margin = 0_u32;

        for rule in rules {
            let matches_tag = rule.selector == tag;
            let matches_class = class_selector
                .as_deref()
                .is_some_and(|sel| sel == rule.selector);
            if matches_tag || matches_class {
                for decl in &rule.declarations {
                    match decl.property.as_str() {
                        "width" => width_override = Some(decl.value_px),
                        "height" => height_override = Some(decl.value_px),
                        "padding" => padding = decl.value_px,
                        "margin" => margin = decl.value_px,
                        _ => {}
                    }
                }
            }
        }

        let x = origin_x
            .saturating_add(margin)
            .min(self.config.viewport_width);
        let y = (*cursor_y)
            .saturating_add(margin)
            .min(self.config.viewport_height);
        let max_w = available_width.saturating_sub(margin.saturating_mul(2));
        let width = width_override
            .unwrap_or(max_w)
            .min(self.config.viewport_width.saturating_sub(x));
        let default_height = 24_u32.saturating_add(padding.saturating_mul(2));
        let height = height_override
            .unwrap_or(default_height)
            .min(self.config.viewport_height.saturating_sub(y));

        out.push(BrowserLayoutBox {
            node_id: node.node_id,
            tag: tag.to_string(),
            x,
            y,
            width,
            height,
        });

        let mut child_y = y.saturating_add(padding);
        let child_x = x.saturating_add(padding);
        let child_width = width.saturating_sub(padding.saturating_mul(2));

        for child in &node.children {
            self.layout_node(child, rules, child_x, &mut child_y, child_width, out);
        }

        let block_bottom = y.saturating_add(height).max(child_y);
        *cursor_y = block_bottom
            .saturating_add(margin)
            .min(self.config.viewport_height);
    }

    /// Executa parsing HTML/CSS, layout determinístico e persiste recibo + evidência no `ArtifactStore`.
    pub fn render_to_store(
        &self,
        html: &str,
        css: &str,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(BrowserDomReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let (dom_root, node_count, max_depth_observed) = self.parse_html(html)?;
        let css_rules = self.parse_css(css)?;
        let layout_boxes = self.compute_layout(&dom_root, &css_rules);

        let state_digest = canonical_struct_digest(&BrowserStatePreimage {
            viewport_width: self.config.viewport_width,
            viewport_height: self.config.viewport_height,
            node_count,
            max_depth_observed,
            css_rule_count: css_rules.len(),
            dom_root: &dom_root,
            layout_boxes: &layout_boxes,
        })?;

        let receipt = BrowserDomReceipt {
            lab_id: Self::LAB_ID.to_string(),
            viewport_width: self.config.viewport_width,
            viewport_height: self.config.viewport_height,
            node_count,
            max_depth_observed,
            css_rule_count: css_rules.len(),
            ui_security_authority: false,
            dom_root,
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
            "chk-lab08-browser-dom-layout-fail-closed",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
    }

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

    /// Constrói e valida em modo *fail-closed* o manifesto canônico (`usf.lab.manifest.v1`) para `LAB-08`.
    pub fn validated_manifest(ucc_ref: String) -> Result<LabManifest, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        let manifest = Self::manifest(ucc_ref);
        manifest.validate()?;
        Ok(manifest)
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
