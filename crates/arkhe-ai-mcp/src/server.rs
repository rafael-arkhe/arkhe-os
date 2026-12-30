use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use arkhe_usf::aos_json_c14n_1::{
    canonicalize_aos_json_c14n_1, is_valid_extension_namespace, ArrayPolicy, CanonicalizeOptions,
    AOS_JSON_C14N_1_SAFE_UINT_MAX,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::session::{
    InMemorySessionStore, McpSession, McpSessionStore, SessionConfig, SessionStoreError,
    MCP_SESSION_ID_HEADER,
};
pub use crate::stdio::{McpStdioTransport, StdioTransport};

/// Manifesto `AdapterManifest v0.2` embarcado no binário `arkhe-ai-mcp`.
pub const EMBEDDED_MCP_ADAPTER_MANIFEST_V02_JSON: &str =
    include_str!("../adapter-manifest.v0.2.json");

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

impl ValidatedAdapterManifest {
    /// Retorna o `manifest_id` canônico do manifesto validado no boot.
    #[must_use]
    pub fn manifest_id(&self) -> &str {
        &self.manifest.manifest_id
    }

    /// Retorna o `adapter_identity.adapter_id` canônico do manifesto validado no boot.
    #[must_use]
    pub fn adapter_id(&self) -> &str {
        &self.manifest.adapter_identity.adapter_id
    }

    /// Retorna o digest SHA-256 canônico (`AOS-JSON-C14N-1`) do manifesto validado no boot.
    #[must_use]
    pub fn canonical_sha256_hex(&self) -> &str {
        &self.canonical_sha256_hex
    }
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

impl McpAdapterManifest {
    /// Faz o parsing estrito `AOS-JSON-C14N-1` (S0) e valida integralmente o manifesto
    /// contra o schema normativo P9 (`AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json`, S2)
    /// em modo fail-closed.
    pub fn parse_and_validate_v02(
        raw_bytes: &[u8],
    ) -> Result<ValidatedAdapterManifest, AdapterManifestError> {
        let opts = CanonicalizeOptions {
            require_root_object: true,
            reject_envelope_fields_in_root: true,
            array_policy: ArrayPolicy::ucf_adapter_manifest_v02(),
            extension_registry: None,
        };
        let canonical = canonicalize_aos_json_c14n_1(raw_bytes, &opts).map_err(|err| {
            AdapterManifestError::Canonicalization {
                detail: err.to_string(),
            }
        })?;
        let manifest: Self = serde_json::from_slice(&canonical.bytes).map_err(|err| {
            AdapterManifestError::SchemaViolation {
                field: "$".to_string(),
                detail: err.to_string(),
            }
        })?;
        manifest.validate_schema_v02()?;
        Ok(ValidatedAdapterManifest {
            manifest,
            canonical_sha256_hex: canonical.sha256_hex,
        })
    }

    /// Valida todas as restrições estruturais e referenciais do schema P9 (`v0.2`).
    pub fn validate_schema_v02(&self) -> Result<(), AdapterManifestError> {
        validate_identifier("manifest_id", &self.manifest_id)?;
        validate_semver("manifest_version", &self.manifest_version)?;
        if self.contract_version != MCP_ADAPTER_MANIFEST_CONTRACT_VERSION {
            return Err(schema_err(
                "contract_version",
                format!(
                    "esperado `{MCP_ADAPTER_MANIFEST_CONTRACT_VERSION}`, recebido `{}`",
                    self.contract_version
                ),
            ));
        }

        // adapter_identity
        let id = &self.adapter_identity;
        validate_identifier("adapter_identity.adapter_id", &id.adapter_id)?;
        validate_semver("adapter_identity.adapter_version", &id.adapter_version)?;
        validate_digest256(
            "adapter_identity.implementation_digest",
            &id.implementation_digest,
        )?;
        validate_identifier("adapter_identity.publisher_id", &id.publisher_id)?;
        validate_identifier("adapter_identity.signing_key_id", &id.signing_key_id)?;
        validate_enum(
            "adapter_identity.signature_profile",
            &id.signature_profile,
            &["ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65"],
        )?;
        validate_absolute_uri("adapter_identity.source_repository", &id.source_repository)?;
        validate_absolute_uri("adapter_identity.build_provenance", &id.build_provenance)?;
        for (idx, platform) in id.supported_platforms.iter().enumerate() {
            validate_non_empty(
                &format!("adapter_identity.supported_platforms[{idx}]"),
                platform,
            )?;
        }
        validate_enum(
            "adapter_identity.lifecycle_state",
            &id.lifecycle_state,
            &[
                "DECLARED",
                "UNDER_REVIEW",
                "CONDITIONALLY_APPROVED",
                "SUSPENDED",
                "REVOKED",
                "RETIRED",
            ],
        )?;

        // protocol_bindings
        let mut protocol_ids = BTreeSet::new();
        for (idx, pb) in self.protocol_bindings.iter().enumerate() {
            let p = format!("protocol_bindings[{idx}]");
            validate_identifier(&format!("{p}.protocol_binding_id"), &pb.protocol_binding_id)?;
            validate_identifier(&format!("{p}.protocol_family"), &pb.protocol_family)?;
            validate_non_empty(&format!("{p}.protocol_version"), &pb.protocol_version)?;
            validate_absolute_uri(&format!("{p}.conformance_ref"), &pb.conformance_ref)?;
            validate_non_empty(&format!("{p}.implementation_name"), &pb.implementation_name)?;
            validate_non_empty(
                &format!("{p}.implementation_version"),
                &pb.implementation_version,
            )?;
            protocol_ids.insert(pb.protocol_binding_id.as_str());
        }

        // transport_bindings
        let mut transport_ids = BTreeSet::new();
        for (idx, tb) in self.transport_bindings.iter().enumerate() {
            let p = format!("transport_bindings[{idx}]");
            validate_identifier(
                &format!("{p}.transport_binding_id"),
                &tb.transport_binding_id,
            )?;
            validate_non_empty(&format!("{p}.transport_name"), &tb.transport_name)?;
            validate_non_empty(&format!("{p}.transport_version"), &tb.transport_version)?;
            validate_identifier(&format!("{p}.security_profile"), &tb.security_profile)?;
            transport_ids.insert(tb.transport_binding_id.as_str());
        }

        // endpoint_profiles
        let mut endpoint_ids = BTreeSet::new();
        for (idx, ep) in self.endpoint_profiles.iter().enumerate() {
            let p = format!("endpoint_profiles[{idx}]");
            validate_identifier(&format!("{p}.endpoint_profile_id"), &ep.endpoint_profile_id)?;
            for (i, pid) in ep.protocol_binding_ids.iter().enumerate() {
                let field = format!("{p}.protocol_binding_ids[{i}]");
                validate_identifier(&field, pid)?;
                if !protocol_ids.contains(pid.as_str()) {
                    return Err(schema_err(
                        &field,
                        format!("protocol_binding_id não declarado: `{pid}`"),
                    ));
                }
            }
            for (i, tid) in ep.transport_binding_ids.iter().enumerate() {
                let field = format!("{p}.transport_binding_ids[{i}]");
                validate_identifier(&field, tid)?;
                if !transport_ids.contains(tid.as_str()) {
                    return Err(schema_err(
                        &field,
                        format!("transport_binding_id não declarado: `{tid}`"),
                    ));
                }
            }
            validate_enum(
                &format!("{p}.endpoint_kind"),
                &ep.endpoint_kind,
                &[
                    "CLIENT", "SERVER", "BROKER", "PEER", "GATEWAY", "DEVICE", "SERVICE",
                ],
            )?;
            validate_enum(
                &format!("{p}.exposure"),
                &ep.exposure,
                &[
                    "LOCAL",
                    "PRIVATE_NETWORK",
                    "FEDERATED",
                    "PUBLIC",
                    "CROSS_DOMAIN",
                ],
            )?;
            validate_non_empty(&format!("{p}.endpoint_template"), &ep.endpoint_template)?;
            endpoint_ids.insert(ep.endpoint_profile_id.as_str());
        }

        // risk_profiles
        let mut risk_ids = BTreeSet::new();
        for (idx, rp) in self.risk_profiles.iter().enumerate() {
            let p = format!("risk_profiles[{idx}]");
            validate_identifier(&format!("{p}.risk_profile_id"), &rp.risk_profile_id)?;
            validate_enum(
                &format!("{p}.operation_type"),
                &rp.operation_type,
                OPERATION_TYPES,
            )?;
            validate_enum(
                &format!("{p}.resource_class"),
                &rp.resource_class,
                RESOURCE_CLASSES,
            )?;
            validate_enum(&format!("{p}.exposure"), &rp.exposure, EXPOSURES)?;
            validate_enum(
                &format!("{p}.impact"),
                &rp.impact,
                &["NONE", "LIMITED", "MATERIAL", "HIGH", "CRITICAL"],
            )?;
            validate_enum(
                &format!("{p}.reversibility"),
                &rp.reversibility,
                REVERSIBILITIES,
            )?;
            validate_enum(
                &format!("{p}.authority_required"),
                &rp.authority_required,
                &[
                    "NONE",
                    "READ_CAPABILITY",
                    "WRITE_CAPABILITY",
                    "DELEGATED_CAPABILITY",
                    "HUMAN_APPROVAL",
                    "EXTERNAL_APPROVAL",
                ],
            )?;
            for (i, ev) in rp.evidence_requirement.iter().enumerate() {
                validate_enum(
                    &format!("{p}.evidence_requirement[{i}]"),
                    ev,
                    EVIDENCE_TYPES,
                )?;
            }
            risk_ids.insert(rp.risk_profile_id.as_str());
        }

        // capability_requirements
        let mut capability_ids = BTreeSet::new();
        for (idx, cr) in self.capability_requirements.iter().enumerate() {
            let p = format!("capability_requirements[{idx}]");
            validate_identifier(
                &format!("{p}.capability_profile_id"),
                &cr.capability_profile_id,
            )?;
            for (i, act) in cr.required_actions.iter().enumerate() {
                validate_identifier(&format!("{p}.required_actions[{i}]"), act)?;
            }
            for (i, res) in cr.resource_scope.iter().enumerate() {
                validate_identifier(&format!("{p}.resource_scope[{i}]"), res)?;
            }
            validate_identifier(&format!("{p}.audience"), &cr.audience)?;
            validate_safe_uint(
                &format!("{p}.max_delegation_depth"),
                cr.max_delegation_depth,
            )?;
            validate_positive_uint(
                &format!("{p}.max_lifetime_seconds"),
                cr.max_lifetime_seconds,
            )?;
            for (i, apr) in cr.approval_requirements.iter().enumerate() {
                validate_identifier(&format!("{p}.approval_requirements[{i}]"), apr)?;
            }
            validate_identifier(&format!("{p}.revocation_domain"), &cr.revocation_domain)?;
            capability_ids.insert(cr.capability_profile_id.as_str());
        }

        // evidence_profiles
        let mut evidence_ids = BTreeSet::new();
        for (idx, evp) in self.evidence_profiles.iter().enumerate() {
            let p = format!("evidence_profiles[{idx}]");
            validate_identifier(
                &format!("{p}.evidence_profile_id"),
                &evp.evidence_profile_id,
            )?;
            for (i, ev) in evp.required_evidence_types.iter().enumerate() {
                validate_enum(
                    &format!("{p}.required_evidence_types[{i}]"),
                    ev,
                    EVIDENCE_TYPES,
                )?;
            }
            validate_safe_uint(&format!("{p}.retention_seconds"), evp.retention_seconds)?;
            evidence_ids.insert(evp.evidence_profile_id.as_str());
        }

        // identity_profiles
        for (idx, ip) in self.identity_profiles.iter().enumerate() {
            let p = format!("identity_profiles[{idx}]");
            validate_identifier(&format!("{p}.identity_profile_id"), &ip.identity_profile_id)?;
            validate_non_empty(&format!("{p}.namespace"), &ip.namespace)?;
            validate_non_empty(
                &format!("{p}.authentication_method"),
                &ip.authentication_method,
            )?;
            validate_non_empty(&format!("{p}.verification_method"), &ip.verification_method)?;
            validate_enum(
                &format!("{p}.identity_state"),
                &ip.identity_state,
                &[
                    "DECLARED",
                    "OBSERVED",
                    "AUTHENTICATED",
                    "BOUND",
                    "REVOKED",
                    "UNKNOWN",
                ],
            )?;
            validate_absolute_uri(&format!("{p}.revocation_source"), &ip.revocation_source)?;
            let mut seen_refs = BTreeSet::new();
            for (i, uri) in ip.evidence_refs.iter().enumerate() {
                let field = format!("{p}.evidence_refs[{i}]");
                validate_absolute_uri(&field, uri)?;
                if !seen_refs.insert(uri.as_str()) {
                    return Err(schema_err(
                        &field,
                        format!("URI duplicada em evidence_refs (C14N-B02): `{uri}`"),
                    ));
                }
            }
        }

        // resource_catalog & operation_catalog (validação + referências cruzadas)
        let mut resource_ids = BTreeSet::new();
        for (idx, res) in self.resource_catalog.iter().enumerate() {
            let p = format!("resource_catalog[{idx}]");
            validate_identifier(&format!("{p}.resource_id"), &res.resource_id)?;
            validate_non_empty(&format!("{p}.resource_type"), &res.resource_type)?;
            validate_enum(
                &format!("{p}.resource_class"),
                &res.resource_class,
                RESOURCE_CLASSES,
            )?;
            validate_non_empty(&format!("{p}.namespace"), &res.namespace)?;
            validate_identifier(&format!("{p}.owner_identity"), &res.owner_identity)?;
            for (i, epid) in res.endpoint_profile_ids.iter().enumerate() {
                let field = format!("{p}.endpoint_profile_ids[{i}]");
                validate_identifier(&field, epid)?;
                if !endpoint_ids.contains(epid.as_str()) {
                    return Err(schema_err(
                        &field,
                        format!("endpoint_profile_id não declarado: `{epid}`"),
                    ));
                }
            }
            validate_enum(
                &format!("{p}.sensitivity"),
                &res.sensitivity,
                &[
                    "PUBLIC",
                    "INTERNAL",
                    "CONFIDENTIAL",
                    "RESTRICTED",
                    "UNKNOWN",
                ],
            )?;
            validate_enum(
                &format!("{p}.criticality"),
                &res.criticality,
                &["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"],
            )?;
            for (i, op_id) in res.allowed_operations.iter().enumerate() {
                validate_identifier(&format!("{p}.allowed_operations[{i}]"), op_id)?;
            }
            validate_absolute_uri(&format!("{p}.provenance"), &res.provenance)?;
            resource_ids.insert(res.resource_id.as_str());
        }

        let mut operation_ids = BTreeSet::new();
        for (idx, op) in self.operation_catalog.iter().enumerate() {
            let p = format!("operation_catalog[{idx}]");
            validate_identifier(&format!("{p}.operation_id"), &op.operation_id)?;
            validate_semver(&format!("{p}.operation_version"), &op.operation_version)?;
            validate_non_empty(&format!("{p}.operation_name"), &op.operation_name)?;
            validate_enum(
                &format!("{p}.operation_type"),
                &op.operation_type,
                OPERATION_TYPES,
            )?;
            for (i, rid) in op.resource_ids.iter().enumerate() {
                let field = format!("{p}.resource_ids[{i}]");
                validate_identifier(&field, rid)?;
                if !resource_ids.contains(rid.as_str()) {
                    return Err(schema_err(
                        &field,
                        format!("resource_id não declarado: `{rid}`"),
                    ));
                }
            }
            for (i, epid) in op.endpoint_profile_ids.iter().enumerate() {
                let field = format!("{p}.endpoint_profile_ids[{i}]");
                validate_identifier(&field, epid)?;
                if !endpoint_ids.contains(epid.as_str()) {
                    return Err(schema_err(
                        &field,
                        format!("endpoint_profile_id não declarado: `{epid}`"),
                    ));
                }
            }
            validate_absolute_uri(&format!("{p}.input_schema_ref"), &op.input_schema_ref)?;
            validate_absolute_uri(&format!("{p}.output_schema_ref"), &op.output_schema_ref)?;
            validate_positive_uint(&format!("{p}.timeout_ms"), op.timeout_ms)?;
            validate_enum(
                &format!("{p}.idempotency_mode"),
                &op.idempotency_mode,
                &[
                    "AT_MOST_ONCE",
                    "REMOTE_IDEMPOTENT",
                    "REMOTE_STATUS_QUERY",
                    "MANUAL_RECONCILIATION",
                    "NO_RETRY",
                ],
            )?;
            validate_enum(
                &format!("{p}.reversibility"),
                &op.reversibility,
                REVERSIBILITIES,
            )?;
            validate_identifier(&format!("{p}.risk_profile_id"), &op.risk_profile_id)?;
            if !risk_ids.contains(op.risk_profile_id.as_str()) {
                return Err(schema_err(
                    &format!("{p}.risk_profile_id"),
                    format!("risk_profile_id não declarado: `{}`", op.risk_profile_id),
                ));
            }
            validate_identifier(
                &format!("{p}.capability_profile_id"),
                &op.capability_profile_id,
            )?;
            if !capability_ids.contains(op.capability_profile_id.as_str()) {
                return Err(schema_err(
                    &format!("{p}.capability_profile_id"),
                    format!(
                        "capability_profile_id não declarado: `{}`",
                        op.capability_profile_id
                    ),
                ));
            }
            validate_identifier(&format!("{p}.evidence_profile_id"), &op.evidence_profile_id)?;
            if !evidence_ids.contains(op.evidence_profile_id.as_str()) {
                return Err(schema_err(
                    &format!("{p}.evidence_profile_id"),
                    format!(
                        "evidence_profile_id não declarado: `{}`",
                        op.evidence_profile_id
                    ),
                ));
            }
            operation_ids.insert(op.operation_id.as_str());
        }

        // resource_limits
        let rl = &self.resource_limits;
        validate_enum(
            "resource_limits.quota_scope",
            &rl.quota_scope,
            &["ADAPTER", "PRINCIPAL", "LINEAGE", "DOMAIN", "GLOBAL"],
        )?;
        validate_safe_uint("resource_limits.max_connections", rl.max_connections)?;
        validate_safe_uint("resource_limits.max_sessions", rl.max_sessions)?;
        validate_safe_uint("resource_limits.max_requests", rl.max_requests)?;
        validate_safe_uint("resource_limits.max_bytes", rl.max_bytes)?;
        validate_safe_uint("resource_limits.max_memory_bytes", rl.max_memory_bytes)?;
        validate_safe_uint("resource_limits.max_cpu_millis", rl.max_cpu_millis)?;
        validate_safe_uint(
            "resource_limits.max_pending_operations",
            rl.max_pending_operations,
        )?;
        validate_safe_uint(
            "resource_limits.max_execution_seconds",
            rl.max_execution_seconds,
        )?;

        // recovery_profile (invariantes normativos fail-closed P9)
        let rec = &self.recovery_profile;
        if rec.timeout_outcome != "UNCONFIRMED" {
            return Err(schema_err(
                "recovery_profile.timeout_outcome",
                format!(
                    "constante normativa violada: esperado `UNCONFIRMED`, recebido `{}`",
                    rec.timeout_outcome
                ),
            ));
        }
        if rec.acknowledgement_is_terminal {
            return Err(schema_err(
                "recovery_profile.acknowledgement_is_terminal",
                "constante normativa violada: `acknowledgement_is_terminal` deve ser `false` (ACK != COMPLETED)",
            ));
        }
        if rec.blind_retry_allowed {
            return Err(schema_err(
                "recovery_profile.blind_retry_allowed",
                "constante normativa violada: `blind_retry_allowed` deve ser `false`",
            ));
        }
        if rec.unknown_outcome != "UNCONFIRMED" {
            return Err(schema_err(
                "recovery_profile.unknown_outcome",
                format!(
                    "constante normativa violada: esperado `UNCONFIRMED`, recebido `{}`",
                    rec.unknown_outcome
                ),
            ));
        }
        if let Some(status_op) = rec.status_query_operation_id.as_deref() {
            validate_identifier("recovery_profile.status_query_operation_id", status_op)?;
            if !operation_ids.contains(status_op) {
                return Err(schema_err(
                    "recovery_profile.status_query_operation_id",
                    format!("operation_id não declarado no catálogo: `{status_op}`"),
                ));
            }
        }
        for (i, comp_op) in rec.compensation_operation_ids.iter().enumerate() {
            let field = format!("recovery_profile.compensation_operation_ids[{i}]");
            validate_identifier(&field, comp_op)?;
            if !operation_ids.contains(comp_op.as_str()) {
                return Err(schema_err(
                    &field,
                    format!("operation_id de compensação não declarado: `{comp_op}`"),
                ));
            }
        }

        // conformance_profile
        let cp = &self.conformance_profile;
        for (i, tpid) in cp.required_test_profile_ids.iter().enumerate() {
            validate_identifier(
                &format!("conformance_profile.required_test_profile_ids[{i}]"),
                tpid,
            )?;
        }
        for (i, ev) in cp.required_evidence_types.iter().enumerate() {
            validate_enum(
                &format!("conformance_profile.required_evidence_types[{i}]"),
                ev,
                EVIDENCE_TYPES,
            )?;
        }
        for (i, scope) in cp.homologation_scope.iter().enumerate() {
            validate_identifier(
                &format!("conformance_profile.homologation_scope[{i}]"),
                scope,
            )?;
        }

        // declared_constraints
        for (idx, dc) in self.declared_constraints.iter().enumerate() {
            let p = format!("declared_constraints[{idx}]");
            validate_identifier(&format!("{p}.constraint_id"), &dc.constraint_id)?;
            validate_non_empty(&format!("{p}.description"), &dc.description)?;
        }

        // extensions
        for (ns, ext) in &self.extensions {
            if !is_valid_extension_namespace(ns) {
                return Err(schema_err(
                    &format!("extensions.{ns}"),
                    "namespace de extensão fora do padrão reverso obrigatório",
                ));
            }
            validate_semver(
                &format!("extensions.{ns}.extension_version"),
                &ext.extension_version,
            )?;
            validate_digest256(
                &format!("extensions.{ns}.schema_digest"),
                &ext.schema_digest,
            )?;
            if !ext.data.is_object() {
                return Err(schema_err(
                    &format!("extensions.{ns}.data"),
                    "campo `data` da extensão deve ser um objeto JSON",
                ));
            }
        }

        Ok(())
    }
}

const OPERATION_TYPES: &[&str] = &[
    "READ",
    "SUBSCRIBE",
    "PUBLISH",
    "WRITE",
    "DELETE",
    "EXECUTE",
    "TRANSFER",
    "CONTROL",
];

const RESOURCE_CLASSES: &[&str] = &[
    "PUBLIC_DATA",
    "PRIVATE_DATA",
    "COMPUTE",
    "STORAGE",
    "IDENTITY",
    "FINANCIAL",
    "PHYSICAL",
    "CRITICAL",
];

const EXPOSURES: &[&str] = &[
    "LOCAL",
    "PRIVATE_NETWORK",
    "FEDERATED",
    "PUBLIC",
    "CROSS_DOMAIN",
];

const REVERSIBILITIES: &[&str] = &[
    "REVERSIBLE",
    "COMPENSATABLE",
    "PARTIALLY_REVERSIBLE",
    "IRREVERSIBLE",
    "UNKNOWN",
];

const EVIDENCE_TYPES: &[&str] = &[
    "TRANSPORT",
    "IDENTITY",
    "INTENT",
    "EXECUTION",
    "OUTCOME",
    "INDEPENDENT_VERIFICATION",
];

fn schema_err(field: &str, detail: impl Into<String>) -> AdapterManifestError {
    AdapterManifestError::SchemaViolation {
        field: field.to_string(),
        detail: detail.into(),
    }
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), AdapterManifestError> {
    if value.is_empty() {
        return Err(schema_err(field, "string não pode ser vazia (minLength=1)"));
    }
    Ok(())
}

fn validate_enum(field: &str, value: &str, allowed: &[&str]) -> Result<(), AdapterManifestError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(schema_err(
            field,
            format!("valor `{value}` fora do conjunto enum permitido {allowed:?}"),
        ))
    }
}

fn validate_identifier(field: &str, value: &str) -> Result<(), AdapterManifestError> {
    let bytes = value.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_uppercase()
        && bytes[1..].iter().all(|b| {
            b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b':' | b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(schema_err(
            field,
            format!("identificador inválido `{value}` (esperado ^[A-Z][A-Z0-9._:-]*$, 1..=128)"),
        ))
    }
}

fn validate_semver(field: &str, value: &str) -> Result<(), AdapterManifestError> {
    let core_and_pre = match value.split_once('+') {
        Some((left, right)) => {
            if right.is_empty()
                || !right
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return Err(schema_err(field, format!("semver inválido `{value}`")));
            }
            left
        }
        None => value,
    };
    let core = match core_and_pre.split_once('-') {
        Some((left, right)) => {
            if right.is_empty()
                || !right
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return Err(schema_err(field, format!("semver inválido `{value}`")));
            }
            left
        }
        None => core_and_pre,
    };
    let parts: Vec<&str> = core.split('.').collect();
    let ok = parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        });
    if ok {
        Ok(())
    } else {
        Err(schema_err(field, format!("semver inválido `{value}`")))
    }
}

fn validate_digest256(field: &str, value: &str) -> Result<(), AdapterManifestError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(schema_err(
            field,
            format!("digest SHA-256 inválido `{value}` (esperado ^[0-9a-f]{{64}}$)"),
        ))
    }
}

fn validate_absolute_uri(field: &str, value: &str) -> Result<(), AdapterManifestError> {
    let Some((scheme, rest)) = value.split_once(':') else {
        return Err(schema_err(
            field,
            format!("URI absoluta inválida `{value}` (esquema ausente)"),
        ));
    };
    let sb = scheme.as_bytes();
    let scheme_ok = !sb.is_empty()
        && sb[0].is_ascii_alphabetic()
        && sb[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok || rest.is_empty() {
        return Err(schema_err(
            field,
            format!("URI absoluta inválida `{value}`"),
        ));
    }
    let rb = rest.as_bytes();
    for (i, &b) in rb.iter().enumerate() {
        if b <= 0x20
            || b == 0x7F
            || matches!(
                b,
                b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
            )
        {
            return Err(schema_err(
                field,
                format!("URI absoluta inválida `{value}`"),
            ));
        }
        if b == b'%'
            && (i + 2 >= rb.len()
                || !rb[i + 1].is_ascii_hexdigit()
                || !rb[i + 2].is_ascii_hexdigit())
        {
            return Err(schema_err(
                field,
                format!("URI absoluta inválida `{value}`"),
            ));
        }
    }
    if let Some(after) = rest.strip_prefix("//") {
        let authority = after.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() {
            return Err(schema_err(
                field,
                format!("URI absoluta com autoridade vazia `{value}`"),
            ));
        }
    }
    Ok(())
}

fn validate_safe_uint(field: &str, value: u64) -> Result<(), AdapterManifestError> {
    if value > AOS_JSON_C14N_1_SAFE_UINT_MAX {
        return Err(schema_err(
            field,
            format!("inteiro {value} excede o máximo seguro {AOS_JSON_C14N_1_SAFE_UINT_MAX}"),
        ));
    }
    Ok(())
}

fn validate_positive_uint(field: &str, value: u64) -> Result<(), AdapterManifestError> {
    if value == 0 || value > AOS_JSON_C14N_1_SAFE_UINT_MAX {
        return Err(schema_err(
            field,
            format!(
                "inteiro positivo fora do intervalo [1..{AOS_JSON_C14N_1_SAFE_UINT_MAX}]: {value}"
            ),
        ));
    }
    Ok(())
}

pub struct McpServer;

impl McpServer {
    /// Valida em modo fail-closed o `AdapterManifest v0.2` embarcado no binário `arkhe-ai-mcp`.
    pub fn validate_embedded_manifest() -> Result<ValidatedAdapterManifest, AdapterManifestError> {
        Self::boot_with_manifest_bytes(EMBEDDED_MCP_ADAPTER_MANIFEST_V02_JSON.as_bytes())
    }

    /// Retorna o `ValidatedAdapterManifest` embarcado padrão em cache estático (`OnceLock`).
    pub fn embedded_manifest_arc() -> Arc<ValidatedAdapterManifest> {
        static EMBEDDED: OnceLock<Arc<ValidatedAdapterManifest>> = OnceLock::new();
        Arc::clone(EMBEDDED.get_or_init(|| {
            Arc::new(
                Self::validate_embedded_manifest()
                    .expect("AdapterManifest v0.2 embarcado em arkhe-ai-mcp deve ser válido"),
            )
        }))
    }

    /// Executa a validação de boot fail-closed a partir dos bytes brutos de um `AdapterManifest v0.2`.
    pub fn boot_with_manifest_bytes(
        raw_bytes: &[u8],
    ) -> Result<ValidatedAdapterManifest, AdapterManifestError> {
        McpAdapterManifest::parse_and_validate_v02(raw_bytes)
    }

    /// Valida o manifesto no boot respeitando `ARKHE_MCP_ADAPTER_MANIFEST_PATH` quando definido,
    /// ou o manifesto embarcado padrão caso a variável não esteja presente.
    pub fn boot_from_env() -> Result<ValidatedAdapterManifest, AdapterManifestError> {
        match std::env::var(ARKHE_MCP_ADAPTER_MANIFEST_PATH_ENV) {
            Ok(path) => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(AdapterManifestError::Io {
                        path,
                        detail: format!(
                            "{ARKHE_MCP_ADAPTER_MANIFEST_PATH_ENV} definido como vazio"
                        ),
                    });
                }
                let raw = std::fs::read(trimmed).map_err(|err| AdapterManifestError::Io {
                    path: trimmed.to_string(),
                    detail: err.to_string(),
                })?;
                Self::boot_with_manifest_bytes(&raw)
            }
            Err(std::env::VarError::NotPresent) => Self::validate_embedded_manifest(),
            Err(std::env::VarError::NotUnicode(_)) => Err(AdapterManifestError::Io {
                path: "<não-UTF-8>".to_string(),
                detail: format!("{ARKHE_MCP_ADAPTER_MANIFEST_PATH_ENV} contém bytes não-UTF-8"),
            }),
        }
    }

    pub fn start() {
        tracing::info!(
            service = "arkhe-ai-mcp",
            "Arkhe MCP Server aceita JSON-RPC via Streamable HTTP (/mcp) e --stdio"
        );
    }
}
