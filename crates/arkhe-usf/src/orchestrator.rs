//! `Build Orchestrator` (`P6`, `F2`).
//!
//! Constrói `G_build` (`H` e `B`) e valida aciclicidade via ordenação topológica
//! de Kahn `O(V + E)` (`ERR_BUILD_GRAPH_CYCLE`), valida ciclos declarados em
//! `G_runtime` (`S`), verifica compatibilidade de portas `PC` (`USF-PC-COMPAT`)
//! e bloqueia em cascata qualquer composição dependente de componente ou artefato
//! `REVOKED` ou `QUARANTINED` (`USF-I18`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::contracts::{
    check_component_substitution, check_port_compatibility, DependencyKind, EvidenceContract,
    LabManifest, LifecycleRecord, UniversalComponentContract, UsfError,
};

/// Ligação declarada entre duas portas `PC` de componentes distintos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortLink {
    pub from_component: String,
    pub from_port_id: String,
    pub to_component: String,
    pub to_port_id: String,
    pub policy_allowed: bool,
}

/// Plano determinístico de build e composição produzido pelo `BuildOrchestrator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPlan {
    /// Ordem topológica de build (`G_build`) em `lab_id`s (dependências primeiro).
    pub build_order: Vec<String>,
    /// Ligações de porta verificadas por `USF-PC-COMPAT`.
    pub verified_links: Vec<PortLink>,
}

/// Orquestrador de build e composição (`P6`).
#[derive(Debug, Default)]
pub struct BuildOrchestrator;

impl BuildOrchestrator {
    pub fn new() -> Self {
        Self
    }

    /// Valida manifestos, `G_build`, `G_runtime`, portas `PC` e estado `LC` em cascata.
    pub fn plan_build(
        &self,
        manifests: &[LabManifest],
        components: &[UniversalComponentContract],
        evidences: &[EvidenceContract],
        lifecycles: &BTreeMap<String, LifecycleRecord>,
        port_links: &[PortLink],
    ) -> Result<BuildPlan, UsfError> {
        let mut manifest_map: BTreeMap<String, &LabManifest> = BTreeMap::new();
        for m in manifests {
            m.validate()?;
            if manifest_map.insert(m.lab_id.clone(), m).is_some() {
                return Err(UsfError::SchemaValidation {
                    detail: format!("manifesto duplicado para '{}'", m.lab_id),
                });
            }
        }

        let mut comp_map: BTreeMap<String, &UniversalComponentContract> = BTreeMap::new();
        for c in components {
            c.validate(evidences)?;
            if comp_map.insert(c.component_id.clone(), c).is_some() {
                return Err(UsfError::SchemaValidation {
                    detail: format!("UCC duplicado para '{}'", c.component_id),
                });
            }
        }

        // 1. Validar G_build (dependências H e B) via Kahn O(V + E)
        let build_order = validate_build_graph_acyclic(&manifest_map)?;

        // 2. Validar G_runtime (dependências S) — ciclos devem ser explicitamente declarados
        //    com startup_order e shutdown_order cobrindo todos os participantes do ciclo.
        validate_runtime_cycles(&manifest_map)?;

        // 3. Bloqueio em cascata (USF-I18): nenhum componente nem dependência/artefato
        //    referenciado pode estar REVOKED ou QUARANTINED.
        validate_cascade_status(&manifest_map, &comp_map, lifecycles, port_links)?;

        // 4. Validar compatibilidade de portas PC (USF-PC-COMPAT)
        for link in port_links {
            let from_ucc =
                comp_map
                    .get(&link.from_component)
                    .ok_or_else(|| UsfError::PortIncompatible {
                        detail: format!(
                            "componente de origem '{}' não encontrado",
                            link.from_component
                        ),
                    })?;
            let to_ucc =
                comp_map
                    .get(&link.to_component)
                    .ok_or_else(|| UsfError::PortIncompatible {
                        detail: format!(
                            "componente de destino '{}' não encontrado",
                            link.to_component
                        ),
                    })?;
            let from_port = from_ucc
                .ports
                .iter()
                .find(|p| p.port_id == link.from_port_id)
                .ok_or_else(|| UsfError::PortIncompatible {
                    detail: format!(
                        "porta '{}' não encontrada em '{}'",
                        link.from_port_id, link.from_component
                    ),
                })?;
            let to_port = to_ucc
                .ports
                .iter()
                .find(|p| p.port_id == link.to_port_id)
                .ok_or_else(|| UsfError::PortIncompatible {
                    detail: format!(
                        "porta '{}' não encontrada em '{}'",
                        link.to_port_id, link.to_component
                    ),
                })?;

            check_port_compatibility(from_port, to_port, link.policy_allowed)?;
        }

        Ok(BuildPlan {
            build_order,
            verified_links: port_links.to_vec(),
        })
    }

    /// Valida *fail-closed* a substituição de `existing` por `replacement`, checando
    /// quarentena/revogação em cascata (`USF-I18`) e compatibilidade estrita de portas
    /// `PortContract` (`USF-I16`).
    pub fn validate_component_substitution(
        &self,
        existing: &UniversalComponentContract,
        replacement: &UniversalComponentContract,
        evidences: &[EvidenceContract],
        lifecycles: &BTreeMap<String, LifecycleRecord>,
    ) -> Result<(), UsfError> {
        for subject in [
            replacement.component_id.as_str(),
            replacement.artifact_ref.as_str(),
            replacement.lab_id.as_str(),
        ] {
            if let Some(lc) = lifecycles.get(subject) {
                if lc.is_cascade_blocked() {
                    return Err(UsfError::CascadeBlocked {
                        detail: format!(
                            "substituto '{}' bloqueado por estado {:?} em '{subject}' (USF-I18)",
                            replacement.component_id, lc.state
                        ),
                    });
                }
            }
        }
        check_component_substitution(existing, replacement, evidences)
    }
}

/// Ordenação topológica determinística de Kahn `O(V + E)` sobre `G_build` (`H` e `B`).
fn validate_build_graph_acyclic(
    manifests: &BTreeMap<String, &LabManifest>,
) -> Result<Vec<String>, UsfError> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for lab_id in manifests.keys() {
        in_degree.insert(lab_id.clone(), 0);
        dependents.insert(lab_id.clone(), Vec::new());
    }

    for (lab_id, manifest) in manifests {
        for dep in &manifest.dependencies {
            if !matches!(dep.kind, DependencyKind::H | DependencyKind::B) {
                continue;
            }
            if !manifests.contains_key(&dep.target_lab) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "dependência de build '{lab_id}' -> '{}' aponta para laboratório ausente",
                        dep.target_lab
                    ),
                });
            }
            // Aresta dirigida: target_lab -> lab_id (target precisa ser construído antes)
            dependents
                .entry(dep.target_lab.clone())
                .or_default()
                .push(lab_id.clone());
            *in_degree.entry(lab_id.clone()).or_insert(0) += 1;
        }
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter_map(|(k, &deg)| if deg == 0 { Some(k.clone()) } else { None })
        .collect();

    let mut order = Vec::with_capacity(manifests.len());
    while let Some(node) = queue.pop_front() {
        order.push(node.clone());
        if let Some(children) = dependents.get(&node) {
            let mut sorted_children = children.clone();
            sorted_children.sort();
            for child in sorted_children {
                if let Some(deg) = in_degree.get_mut(&child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if order.len() != manifests.len() {
        let cycle_nodes: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(k, deg)| if deg > 0 { Some(k) } else { None })
            .collect();
        return Err(UsfError::BuildGraphCycle { nodes: cycle_nodes });
    }

    Ok(order)
}

/// Detecta ciclos em `G_runtime` (`S`) usando DFS/SCC e rejeita *fail-closed* qualquer ciclo
/// sem declaração explícita (`allowed == true`, `startup_order` e `shutdown_order`).
fn validate_runtime_cycles(manifests: &BTreeMap<String, &LabManifest>) -> Result<(), UsfError> {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (lab_id, manifest) in manifests {
        let mut targets = Vec::new();
        for dep in &manifest.dependencies {
            if dep.kind == DependencyKind::S {
                if !manifests.contains_key(&dep.target_lab) {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "dependência de runtime '{lab_id}' -> '{}' aponta para laboratório ausente",
                            dep.target_lab
                        ),
                    });
                }
                targets.push(dep.target_lab.clone());
            }
        }
        adj.insert(lab_id.clone(), targets);
    }

    // Identifica todos os nós que pertencem a pelo menos um ciclo dirigido em G_runtime.
    let mut cyclic_nodes: BTreeSet<String> = BTreeSet::new();
    for start in manifests.keys() {
        if can_reach_self(start, &adj) {
            cyclic_nodes.insert(start.clone());
        }
    }

    if cyclic_nodes.is_empty() {
        return Ok(());
    }

    for node in &cyclic_nodes {
        let manifest = manifests[node];
        let spec = &manifest.runtime_cycles;
        if !spec.allowed {
            return Err(UsfError::UndeclaredRuntimeCycle {
                detail: format!(
                    "laboratório '{node}' participa de ciclo em G_runtime sem runtime_cycles.allowed == true (USF-I08)"
                ),
            });
        }
        if spec.startup_order.is_empty() || spec.shutdown_order.is_empty() {
            return Err(UsfError::UndeclaredRuntimeCycle {
                detail: format!(
                    "laboratório '{node}' participa de ciclo em G_runtime sem startup_order/shutdown_order explícitos (USF-I08)"
                ),
            });
        }
        let startup_set: BTreeSet<&str> = spec.startup_order.iter().map(String::as_str).collect();
        let shutdown_set: BTreeSet<&str> = spec.shutdown_order.iter().map(String::as_str).collect();
        if !startup_set.contains(node.as_str()) || !shutdown_set.contains(node.as_str()) {
            return Err(UsfError::UndeclaredRuntimeCycle {
                detail: format!(
                    "startup_order/shutdown_order de '{node}' não incluem o próprio laboratório (USF-I08)"
                ),
            });
        }
    }

    Ok(())
}

fn can_reach_self(start: &str, adj: &BTreeMap<String, Vec<String>>) -> bool {
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = Vec::new();
    if let Some(neighbors) = adj.get(start) {
        for n in neighbors {
            stack.push(n.as_str());
        }
    }
    while let Some(curr) = stack.pop() {
        if curr == start {
            return true;
        }
        if visited.insert(curr) {
            if let Some(neighbors) = adj.get(curr) {
                for n in neighbors {
                    stack.push(n.as_str());
                }
            }
        }
    }
    false
}

/// Verifica bloqueio em cascata (`USF-I18`) para componentes, laboratórios e artefatos
/// `REVOKED` ou `QUARANTINED`.
fn validate_cascade_status(
    manifests: &BTreeMap<String, &LabManifest>,
    components: &BTreeMap<String, &UniversalComponentContract>,
    lifecycles: &BTreeMap<String, LifecycleRecord>,
    port_links: &[PortLink],
) -> Result<(), UsfError> {
    // 1. Checa cada componente e seu artifact_ref diretamente.
    for (comp_id, ucc) in components {
        if let Some(lc) = lifecycles.get(comp_id) {
            if lc.is_cascade_blocked() {
                return Err(UsfError::CascadeBlocked {
                    detail: format!(
                        "componente '{comp_id}' encontra-se em estado {:?} (USF-I18)",
                        lc.state
                    ),
                });
            }
        }
        if let Some(lc) = lifecycles.get(&ucc.artifact_ref) {
            if lc.is_cascade_blocked() {
                return Err(UsfError::CascadeBlocked {
                    detail: format!(
                        "componente '{comp_id}' depende do artefato '{}' em estado {:?} (USF-I18)",
                        ucc.artifact_ref, lc.state
                    ),
                });
            }
        }
        if let Some(lc) = lifecycles.get(&ucc.lab_id) {
            if lc.is_cascade_blocked() {
                return Err(UsfError::CascadeBlocked {
                    detail: format!(
                        "componente '{comp_id}' pertence ao laboratório '{}' em estado {:?} (USF-I18)",
                        ucc.lab_id, lc.state
                    ),
                });
            }
        }
    }

    // 2. Checa dependências transitivas de manifestos.
    for (lab_id, manifest) in manifests {
        if let Some(lc) = lifecycles.get(lab_id) {
            if lc.is_cascade_blocked() {
                return Err(UsfError::CascadeBlocked {
                    detail: format!("laboratório '{lab_id}' está {:?} (USF-I18)", lc.state),
                });
            }
        }
        for dep in &manifest.dependencies {
            if let Some(lc) = lifecycles.get(&dep.target_lab) {
                if lc.is_cascade_blocked() {
                    return Err(UsfError::CascadeBlocked {
                        detail: format!(
                            "laboratório '{lab_id}' depende de '{}' que está {:?} (USF-I18)",
                            dep.target_lab, lc.state
                        ),
                    });
                }
            }
        }
    }

    // 3. Checa ligações de porta envolvendo componentes bloqueados.
    for link in port_links {
        for endpoint in [&link.from_component, &link.to_component] {
            if let Some(lc) = lifecycles.get(endpoint) {
                if lc.is_cascade_blocked() {
                    return Err(UsfError::CascadeBlocked {
                        detail: format!(
                            "ligação de porta envolve componente '{endpoint}' em estado {:?} (USF-I18)",
                            lc.state
                        ),
                    });
                }
            }
        }
    }

    Ok(())
}
