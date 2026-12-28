//! Laboratório `LAB-19` (IDE Workbench — `Lab19IdeWorkbench`).
//!
//! Define contratos fechados (`#[serde(deny_unknown_fields)]`), portas `PC`
//! explícitas (`PORT_TYPE_BYTECODE_V1` de entrada conectada ao `LAB-06` e
//! `PORT_TYPE_IDE_WORKBENCH_RECEIPT_V1` de saída), manifesto canônico
//! (`usf.lab.manifest.v1` em `Plane::P7`) e executor determinístico *fail-closed*
//! sem autoridade de segurança (`USF-I15` / `TH-12`: toda mutação de configuração
//! exige `SettingsIntent` aprovado pelo `PolicyEngine`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crate::contracts::{
    check_port_compatibility, validate_lab_domain, ArtifactContract, CanonicalizationMode,
    DependencyKind, EpistemicClaim, EvidenceContract, FhsMountPolicy, LabDependency, LabManifest,
    Plane, PortContract, PortDirection, RuntimeCycleSpec, TransportBinding, TrustZone,
    UniversalComponentContract, UsfError, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::governance::{PolicyDecision, PolicyEngine, SettingsIntent};
use crate::lab06_compiler::Lab06ExprCompiler;
use crate::labs::{bytecode_schema_ref, PORT_TYPE_BYTECODE_V1};
use crate::labs_f9::build_f9_evidence;
use crate::store::ArtifactStore;

/// Tipo canônico da porta de saída `PC` para recibos do IDE Workbench (`LAB-19`).
pub const PORT_TYPE_IDE_WORKBENCH_RECEIPT_V1: &str = "usf.f9.ide_workbench_receipt.v1";

/// Referência determinística de schema para a porta `PORT_TYPE_IDE_WORKBENCH_RECEIPT_V1`.
#[must_use]
pub fn ide_workbench_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f9.ide_workbench_receipt.v1")
}

/// Configuração fechada e determinística do IDE Workbench (`LAB-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeWorkbenchConfig {
    /// Número máximo de buffers abertos simultaneamente (`> 0`).
    pub max_buffers: usize,
    /// Tamanho máximo em bytes por buffer (`> 0`).
    pub max_buffer_bytes: usize,
    /// Número máximo de diagnósticos retidos na sessão (`> 0`).
    pub max_diagnostics: usize,
}

impl Default for IdeWorkbenchConfig {
    fn default() -> Self {
        Self {
            max_buffers: 32,
            max_buffer_bytes: 16_384,
            max_diagnostics: 128,
        }
    }
}

impl IdeWorkbenchConfig {
    /// Valida em modo *fail-closed* os limites de orçamento do IDE Workbench.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.max_buffers == 0 || self.max_buffer_bytes == 0 || self.max_diagnostics == 0 {
            return Err(UsfError::SchemaValidation {
                detail:
                    "IdeWorkbenchConfig exige max_buffers, max_buffer_bytes e max_diagnostics > 0"
                        .to_string(),
            });
        }
        Ok(())
    }
}

/// Severidade fechada de um diagnóstico emitido pelo `LAB-19`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdeDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Diagnóstico fechado gerado no fluxo de compilação/verificação do `LAB-19`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeDiagnostic {
    pub buffer_path: String,
    pub severity: IdeDiagnosticSeverity,
    pub code: String,
    pub message: String,
}

/// Especificação fechada de abertura de buffer no `LAB-19`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeBufferSpec {
    pub path: String,
    pub content: String,
}

/// Relatório fechado de compilação de um buffer via porta `PC` conectada ao `LAB-06`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeCompileReport {
    pub buffer_path: String,
    pub bytecode_artifact_digest: String,
    pub symbol_count: usize,
    pub instruction_count: usize,
}

/// Recibo fechado e auditável emitido pelo `LAB-19` (IDE Workbench em `Plane::P7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdeWorkbenchReceipt {
    pub lab_id: String,
    pub plane: Plane,
    pub buffer_count: usize,
    pub compiled_buffers: BTreeMap<String, String>,
    pub approved_settings: BTreeMap<String, String>,
    pub diagnostics: Vec<IdeDiagnostic>,
    pub ui_security_authority: bool,
    pub state_digest: String,
}

#[derive(Serialize)]
struct IdeWorkbenchPreimage<'a> {
    buffers: &'a BTreeMap<String, String>,
    compiled_buffers: &'a BTreeMap<String, String>,
    approved_settings: &'a BTreeMap<String, String>,
    diagnostics: &'a [IdeDiagnostic],
}

fn validate_buffer_path(path: &str) -> Result<(), UsfError> {
    if path.is_empty()
        || path.len() > 256
        || path.starts_with('/')
        || path.contains("..")
        || path.contains('\\')
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "caminho de buffer inválido ou traversal rejeitado fail-closed: '{path}'"
            ),
        });
    }
    Ok(())
}

fn validate_buffer_content(content: &str, max_bytes: usize) -> Result<(), UsfError> {
    if content.len() > max_bytes {
        return Err(UsfError::ResourceBudgetExceeded {
            zone: TrustZone::Z2,
            detail: format!(
                "conteúdo do buffer ({} bytes) excede max_buffer_bytes ({max_bytes})",
                content.len()
            ),
        });
    }
    if content
        .bytes()
        .any(|b| b.is_ascii_control() && b != b'\n' && b != b'\r' && b != b'\t')
    {
        return Err(UsfError::SchemaValidation {
            detail:
                "conteúdo de buffer com caracteres de controle não permitidos rejeitado fail-closed"
                    .to_string(),
        });
    }
    Ok(())
}

/// Executor determinístico *fail-closed* do laboratório `LAB-19` (IDE Workbench).
#[derive(Debug, Clone)]
pub struct Lab19IdeWorkbench {
    config: IdeWorkbenchConfig,
    buffers: BTreeMap<String, String>,
    compiled_buffers: BTreeMap<String, String>,
    approved_settings: BTreeMap<String, String>,
    diagnostics: Vec<IdeDiagnostic>,
}

impl Lab19IdeWorkbench {
    pub const LAB_ID: &'static str = "LAB-19";
    pub const COMPONENT_ID: &'static str = "usf.lab19.ide-workbench";
    pub const CANONICAL_DOMAIN: &'static str = "IDE";

    /// Cria um novo IDE Workbench `LAB-19` validando a configuração em modo *fail-closed*.
    pub fn new(config: IdeWorkbenchConfig) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        config.validate()?;
        Ok(Self {
            config,
            buffers: BTreeMap::new(),
            compiled_buffers: BTreeMap::new(),
            approved_settings: BTreeMap::new(),
            diagnostics: Vec::new(),
        })
    }

    /// Abre um novo buffer validando caminho, limites e caracteres de controle.
    pub fn open_buffer(&mut self, spec: IdeBufferSpec) -> Result<(), UsfError> {
        validate_buffer_path(&spec.path)?;
        validate_buffer_content(&spec.content, self.config.max_buffer_bytes)?;
        if !self.buffers.contains_key(&spec.path) && self.buffers.len() >= self.config.max_buffers {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "número de buffers excede max_buffers ({})",
                    self.config.max_buffers
                ),
            });
        }
        self.buffers.insert(spec.path, spec.content);
        Ok(())
    }

    /// Atualiza o conteúdo de um buffer já aberto.
    pub fn update_buffer(&mut self, path: &str, content: String) -> Result<(), UsfError> {
        validate_buffer_path(path)?;
        validate_buffer_content(&content, self.config.max_buffer_bytes)?;
        let Some(slot) = self.buffers.get_mut(path) else {
            return Err(UsfError::ArtifactNotFound {
                digest: format!("buffer:{path}"),
            });
        };
        *slot = content;
        Ok(())
    }

    /// Consulta o conteúdo atual de um buffer pelo caminho relativo.
    #[must_use]
    pub fn buffer_content(&self, path: &str) -> Option<&str> {
        self.buffers.get(path).map(String::as_str)
    }

    /// Consulta os diagnósticos acumulados na sessão.
    #[must_use]
    pub fn diagnostics(&self) -> &[IdeDiagnostic] {
        &self.diagnostics
    }

    fn push_diagnostic(&mut self, diag: IdeDiagnostic) -> Result<(), UsfError> {
        if self.diagnostics.len() >= self.config.max_diagnostics {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "número de diagnósticos excede max_diagnostics ({})",
                    self.config.max_diagnostics
                ),
            });
        }
        self.diagnostics.push(diag);
        Ok(())
    }

    /// Compila um buffer aberto via ligação explícita de portas `PC` (`LAB-06 -> LAB-19`)
    /// e armazena o `BytecodeProgram` canônico no `ArtifactStore`.
    pub fn compile_buffer_via_lab06(
        &mut self,
        buffer_path: &str,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<IdeCompileReport, UsfError> {
        let Some(source) = self.buffers.get(buffer_path).cloned() else {
            return Err(UsfError::ArtifactNotFound {
                digest: format!("buffer:{buffer_path}"),
            });
        };

        // Valida compatibilidade explícita de portas PC (LAB-06 OUT -> LAB-19 IN) antes de executar
        let lab06_ucc = Lab06ExprCompiler::ucc(sha256_digest(b"lab06-port-check"));
        let lab19_ucc = Self::ucc(sha256_digest(b"lab19-port-check"));
        let out_port = lab06_ucc
            .ports
            .iter()
            .find(|p| p.direction == PortDirection::Out && p.port_type == PORT_TYPE_BYTECODE_V1)
            .ok_or_else(|| UsfError::PortIncompatible {
                detail: "porta OUT PORT_TYPE_BYTECODE_V1 ausente no LAB-06".to_string(),
            })?;
        let in_port = lab19_ucc
            .ports
            .iter()
            .find(|p| p.direction == PortDirection::In && p.port_type == PORT_TYPE_BYTECODE_V1)
            .ok_or_else(|| UsfError::PortIncompatible {
                detail: "porta IN PORT_TYPE_BYTECODE_V1 ausente no LAB-19".to_string(),
            })?;
        check_port_compatibility(out_port, in_port, true)?;

        let program = match Lab06ExprCompiler::compile(&source) {
            Ok(prog) => prog,
            Err(err) => {
                self.push_diagnostic(IdeDiagnostic {
                    buffer_path: buffer_path.to_string(),
                    severity: IdeDiagnosticSeverity::Error,
                    code: "LAB06_COMPILE_ERROR".to_string(),
                    message: err.to_string(),
                })?;
                return Err(err);
            }
        };

        let payload = canonicalize_struct(&program)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Lab06ExprCompiler::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;

        self.compiled_buffers
            .insert(buffer_path.to_string(), ac.content_digest.clone());
        self.push_diagnostic(IdeDiagnostic {
            buffer_path: buffer_path.to_string(),
            severity: IdeDiagnosticSeverity::Info,
            code: "LAB06_COMPILE_OK".to_string(),
            message: format!(
                "Bytecode compilado com {} instruções ({})",
                program.instructions.len(),
                ac.content_digest
            ),
        })?;

        Ok(IdeCompileReport {
            buffer_path: buffer_path.to_string(),
            bytecode_artifact_digest: ac.content_digest,
            symbol_count: program.symbols.len(),
            instruction_count: program.instructions.len(),
        })
    }

    /// Aplica uma mudança de configuração exclusivamente via `SettingsIntent` validado pelo
    /// `PolicyEngine` (`USF-I15` / `TH-12`). Qualquer mutação direta sem `PolicyDecision::Allow`
    /// ou tentativa de sobrescrever controles de segurança (`USF-SEC-I02`) falha *fail-closed*.
    pub fn apply_setting_change(
        &mut self,
        policy: &mut PolicyEngine,
        intent: &SettingsIntent,
        decision: Option<&PolicyDecision>,
    ) -> Result<(), UsfError> {
        policy.apply_settings_intent(intent, decision)?;
        self.approved_settings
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

    /// Emite snapshot canônico fechado do IDE Workbench no `ArtifactStore` com `ui_security_authority: false`.
    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(IdeWorkbenchReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let state_digest = canonical_struct_digest(&IdeWorkbenchPreimage {
            buffers: &self.buffers,
            compiled_buffers: &self.compiled_buffers,
            approved_settings: &self.approved_settings,
            diagnostics: &self.diagnostics,
        })?;
        let receipt = IdeWorkbenchReceipt {
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P7,
            buffer_count: self.buffers.len(),
            compiled_buffers: self.compiled_buffers.clone(),
            approved_settings: self.approved_settings.clone(),
            diagnostics: self.diagnostics.clone(),
            ui_security_authority: false,
            state_digest,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            self.compiled_buffers.values().cloned().collect(),
            created_at_utc,
        )?;
        let evc = build_f9_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab19-ide-workbench-pc-ports-and-settings-intent",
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

    /// Contrato de componente universal (`UCC`) fechado para `LAB-19` (`Plane::P7`).
    #[must_use]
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
                    port_id: "bytecode_in".to_string(),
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
                "ui.render".to_string(),
                "artifact.write".to_string(),
                "compiler.invoke".to_string(),
            ],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    /// Constrói e valida em modo *fail-closed* o manifesto canônico (`usf.lab.manifest.v1`) para `LAB-19`.
    pub fn validated_manifest(ucc_ref: String) -> Result<LabManifest, UsfError> {
        validate_lab_domain(Self::LAB_ID, Self::CANONICAL_DOMAIN)?;
        let manifest = Self::manifest(ucc_ref);
        manifest.validate()?;
        Ok(manifest)
    }

    /// Manifesto canônico fechado (`usf.lab.manifest.v1`) para `LAB-19`.
    #[must_use]
    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic IDE Workbench (P7)".to_string(),
            plane: Plane::P7,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: vec![LabDependency {
                target_lab: "LAB-06".to_string(),
                kind: DependencyKind::S,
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
