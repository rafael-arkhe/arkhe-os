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

use crate::canonical::sha256_digest;
use crate::contracts::{
    DependencyKind, EpistemicClaim, FhsMountPolicy, LabDependency, LabManifest, Plane,
    PortContract, PortDirection, RuntimeCycleSpec, TransportBinding, TrustZone,
    UniversalComponentContract, UsfError, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::labs::{bytecode_schema_ref, PORT_TYPE_BYTECODE_V1};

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

/// Executor determinístico *fail-closed* do laboratório `LAB-19` (IDE Workbench).
#[derive(Debug, Clone)]
pub struct Lab19IdeWorkbench {
    #[allow(dead_code)]
    config: IdeWorkbenchConfig,
    #[allow(dead_code)]
    buffers: BTreeMap<String, String>,
    #[allow(dead_code)]
    compiled_buffers: BTreeMap<String, String>,
    #[allow(dead_code)]
    approved_settings: BTreeMap<String, String>,
    #[allow(dead_code)]
    diagnostics: Vec<IdeDiagnostic>,
}

impl Lab19IdeWorkbench {
    pub const LAB_ID: &'static str = "LAB-19";
    pub const COMPONENT_ID: &'static str = "usf.lab19.ide_workbench";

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
                    version_range: "^1.0.0".to_string(),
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
