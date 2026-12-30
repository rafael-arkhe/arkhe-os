use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::session::{
    InMemorySessionStore, McpSession, McpSessionStore, SessionConfig, SessionStoreError,
    MCP_SESSION_ID_HEADER,
};
pub use crate::stdio::{McpStdioTransport, StdioTransport};

/// Variável de ambiente opcional para apontar um arquivo externo de `AdapterManifest v0.2`
/// validado em modo fail-closed durante o boot do `arkhe-mcp`.
pub const ARKHE_MCP_ADAPTER_MANIFEST_PATH_ENV: &str = "ARKHE_MCP_ADAPTER_MANIFEST_PATH";

/// Versão normativa obrigatória do contrato `AOS-UCF-ADAPTER-MANIFEST` (schema v0.2).
pub const MCP_ADAPTER_MANIFEST_CONTRACT_VERSION: &str = "0.1.0";

/// Contrato estrutural fechado (`additionalProperties: false`) do manifesto de adaptador
/// UCF (`AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json`) embarcado pelo servidor `arkhe-ai-mcp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAdapterManifest {
    pub manifest_id: String,
    pub manifest_version: String,
    pub contract_version: String,
    pub adapter_identity: AdapterIdentity,
    pub protocol_bindings: Vec<ProtocolBinding>,
    pub transport_bindings: Vec<TransportBinding>,
    pub endpoint_profiles: Vec<EndpointProfile>,
    pub operation_catalog: Vec<OperationSpec>,
    pub resource_catalog: Vec<ResourceSpec>,
    pub risk_profiles: Vec<RiskProfile>,
    pub identity_profiles: Vec<IdentityProfile>,
    pub capability_requirements: Vec<CapabilityRequirement>,
    pub evidence_profiles: Vec<EvidenceProfile>,
    pub resource_limits: ResourceLimits,
    pub recovery_profile: RecoveryProfile,
    pub conformance_profile: ConformanceProfile,
    pub declared_constraints: Vec<DeclaredConstraint>,
    pub extensions: BTreeMap<String, ExtensionEnvelope>,
}

/// Identidade e proveniência criptográfica do adaptador MCP (`#/$defs/adapterIdentity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterIdentity {
    pub adapter_id: String,
    pub adapter_version: String,
    pub implementation_digest: String,
    pub publisher_id: String,
    pub signing_key_id: String,
    pub signature_profile: String,
    pub source_repository: String,
    pub build_provenance: String,
    pub supported_platforms: Vec<String>,
    pub lifecycle_state: String,
}

/// Vinculação de protocolo suportada pelo adaptador (`#/$defs/protocolBinding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolBinding {
    pub protocol_binding_id: String,
    pub protocol_family: String,
    pub protocol_version: String,
    pub conformance_ref: String,
    pub implementation_name: String,
    pub implementation_version: String,
}

/// Vinculação de transporte suportada pelo adaptador (`#/$defs/transportBinding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportBinding {
    pub transport_binding_id: String,
    pub transport_name: String,
    pub transport_version: String,
    pub security_profile: String,
}

/// Perfil de endpoint exposto pelo adaptador (`#/$defs/endpointProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointProfile {
    pub endpoint_profile_id: String,
    pub protocol_binding_ids: Vec<String>,
    pub transport_binding_ids: Vec<String>,
    pub endpoint_kind: String,
    pub exposure: String,
    pub endpoint_template: String,
}

/// Especificação de operação catalogada no adaptador (`#/$defs/operation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationSpec {
    pub operation_id: String,
    pub operation_version: String,
    pub operation_name: String,
    pub operation_type: String,
    pub resource_ids: Vec<String>,
    pub endpoint_profile_ids: Vec<String>,
    pub input_schema_ref: String,
    pub output_schema_ref: String,
    pub side_effects: Vec<String>,
    pub preconditions: Vec<String>,
    pub postconditions: Vec<String>,
    pub timeout_ms: u64,
    pub idempotency_mode: String,
    pub reversibility: String,
    pub risk_profile_id: String,
    pub capability_profile_id: String,
    pub evidence_profile_id: String,
}

/// Recurso gerenciado pelo adaptador (`#/$defs/resource`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    pub resource_id: String,
    pub resource_type: String,
    pub resource_class: String,
    pub namespace: String,
    pub owner_identity: String,
    pub endpoint_profile_ids: Vec<String>,
    pub sensitivity: String,
    pub criticality: String,
    pub allowed_operations: Vec<String>,
    pub resource_constraints: Vec<String>,
    pub provenance: String,
}

/// Perfil de risco de operação/recurso (`#/$defs/riskProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskProfile {
    pub risk_profile_id: String,
    pub operation_type: String,
    pub resource_class: String,
    pub exposure: String,
    pub impact: String,
    pub reversibility: String,
    pub authority_required: String,
    pub evidence_requirement: Vec<String>,
}

/// Perfil de identidade na fronteira do adaptador (`#/$defs/identityProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityProfile {
    pub identity_profile_id: String,
    pub namespace: String,
    pub authentication_method: String,
    pub verification_method: String,
    pub identity_state: String,
    pub revocation_source: String,
    pub evidence_refs: Vec<String>,
}

/// Requisitos de capacidade e autorização (`#/$defs/capabilityRequirement`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRequirement {
    pub capability_profile_id: String,
    pub required_actions: Vec<String>,
    pub resource_scope: Vec<String>,
    pub subject_constraints: Vec<String>,
    pub audience: String,
    pub delegation_allowed: bool,
    pub max_delegation_depth: u64,
    pub usage_constraints: Vec<String>,
    pub max_lifetime_seconds: u64,
    pub approval_requirements: Vec<String>,
    pub revocation_domain: String,
}

/// Perfil de evidência e retenção (`#/$defs/evidenceProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceProfile {
    pub evidence_profile_id: String,
    pub required_evidence_types: Vec<String>,
    pub independent_verification_required: bool,
    pub retention_seconds: u64,
    pub evidence_source_constraints: Vec<String>,
}

/// Limites operacionais e cotas do adaptador (`#/$defs/resourceLimits`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub quota_scope: String,
    pub max_connections: u64,
    pub max_sessions: u64,
    pub max_requests: u64,
    pub max_bytes: u64,
    pub max_memory_bytes: u64,
    pub max_cpu_millis: u64,
    pub max_pending_operations: u64,
    pub max_execution_seconds: u64,
}

/// Perfil normativo de recuperação fail-closed (`#/$defs/recoveryProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryProfile {
    pub timeout_outcome: String,
    pub acknowledgement_is_terminal: bool,
    pub blind_retry_allowed: bool,
    pub unknown_outcome: String,
    pub reconciliation_required: bool,
    pub status_query_operation_id: Option<String>,
    pub compensation_operation_ids: Vec<String>,
}

/// Perfil de conformidade e escopo de homologação (`#/$defs/conformanceProfile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceProfile {
    pub required_test_profile_ids: Vec<String>,
    pub required_evidence_types: Vec<String>,
    pub homologation_scope: Vec<String>,
}

/// Restrição declarada do adaptador (`#/$defs/declaredConstraint`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredConstraint {
    pub constraint_id: String,
    pub description: String,
    pub mandatory: bool,
}

/// Envelope de extensão versionada sob namespace reverso (`#/$defs/extensionEnvelope`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionEnvelope {
    pub extension_version: String,
    pub schema_digest: String,
    pub data: Value,
}

/// Manifesto validado no boot juntamente com seu digest SHA-256 canônico (`AOS-JSON-C14N-1`).
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedAdapterManifest {
    pub manifest: McpAdapterManifest,
    pub canonical_sha256_hex: String,
}

/// Erros fail-closed de carregamento e validação do `AdapterManifest v0.2` no boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterManifestError {
    /// Falha ao ler o arquivo configurado em `ARKHE_MCP_ADAPTER_MANIFEST_PATH`.
    Io { path: String, detail: String },
    /// Violação do perfil normativo `AOS-JSON-C14N-1` (S0 / conjuntos / extensões / envelope).
    Canonicalization { detail: String },
    /// Violação estrutural do schema `AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json` (S2 / P9).
    SchemaViolation { field: String, detail: String },
}

impl AdapterManifestError {
    /// Código estruturado estável para diagnóstico operacional fail-closed.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "MCP_ADAPTER_MANIFEST_IO_ERROR",
            Self::Canonicalization { .. } => "MCP_ADAPTER_MANIFEST_C14N_REJECTED",
            Self::SchemaViolation { .. } => "MCP_ADAPTER_MANIFEST_SCHEMA_VIOLATION",
        }
    }
}

impl fmt::Display for AdapterManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, detail } => write!(
                f,
                "FAIL_CLOSED ({}): falha ao ler AdapterManifest v0.2 em `{path}`: {detail}",
                self.error_code()
            ),
            Self::Canonicalization { detail } => write!(
                f,
                "FAIL_CLOSED ({}): violação AOS-JSON-C14N-1 no AdapterManifest v0.2: {detail}",
                self.error_code()
            ),
            Self::SchemaViolation { field, detail } => write!(
                f,
                "FAIL_CLOSED ({}): violação do schema AdapterManifest v0.2 em `{field}`: {detail}",
                self.error_code()
            ),
        }
    }
}

impl std::error::Error for AdapterManifestError {}

pub struct McpServer;

impl McpServer {
    pub fn start() {
        tracing::info!(
            service = "arkhe-ai-mcp",
            "Arkhe MCP Server aceita JSON-RPC via Streamable HTTP (/mcp) e --stdio"
        );
    }
}
