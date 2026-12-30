//! Perfil normativo dedicado `AOS-JSON-C14N-1` (fail-closed) para manifestos UCF.
//!
//! Este módulo permanece estritamente isolado de `crate::canonical` (`USF-CANON-1`),
//! que auto-normaliza NFC para consumidores legados. Sob `AOS-JSON-C14N-1`:
//! - Toda string fora de Unicode `18.0.0` NFC é rejeitada (`REJECTED_NON_NFC_STRING`);
//! - Chaves duplicadas após decodificação de escapes JSON são rejeitadas (`REJECTED_DUPLICATE_KEY`);
//! - Números são restritos a inteiros seguros não negativos `[0..2^53-1]` com gramática
//!   lexical estrita `0 | [1-9][0-9]*` (sem negativos, `-0`, decimais, expoentes ou `NaN`/`Infinity`);
//! - Arrays-conjunto rejeitam duplicatas (`REJECTED_DUPLICATE_SET_MEMBER`) e ordenam em ordem
//!   UTF-16 unsigned (RFC 8785), enquanto arrays-sequência preservam ordem;
//! - Extensões são validadas fail-closed contra o `Extension Registry` (namespace reverso,
//!   versão registrada e `schema_digest` SHA-256 exato);
//! - A serialização final delega ao SSOT `usf_contracts::canon::canonical_jcs_bytes` (RFC 8785),
//!   sem duplicar utilitários de JCS;
//! - O preimage binário de 103 bytes (`ED25519`) e os perfis `ED25519`, `ML_DSA_65` e
//!   `HYBRID_ED25519_ML_DSA_65` são verificados de forma estritamente fail-closed.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use arkhe_pqc_core::{
    keygen_ml_dsa_65_from_seed, verify_ml_dsa_65, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
};
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey};
use serde_json::{Map, Number, Value};
use unicode_normalization::is_nfc;
use usf_contracts::canon::{canonical_jcs_bytes, sha256_bytes_hex};

/// Garantia em tempo de compilação de que a tabela NFC pinada corresponde a Unicode 18.0.0.
const _: () = assert!(
    unicode_normalization::UNICODE_VERSION.0 == 18
        && unicode_normalization::UNICODE_VERSION.1 == 0
        && unicode_normalization::UNICODE_VERSION.2 == 0,
    "AOS-JSON-C14N-1 exige unicode-normalization compilado com Unicode 18.0.0"
);

/// Identificador normativo do perfil de canonicalização.
pub const AOS_JSON_C14N_1_PROFILE_ID: &str = "AOS-JSON-C14N-1";
/// Versão Unicode pinada pelo perfil (`UAX #15`).
pub const AOS_JSON_C14N_1_UNICODE_VERSION: (u8, u8, u8) = (18, 0, 0);
/// Maior inteiro seguro não negativo aceito (`2^53 - 1`).
pub const AOS_JSON_C14N_1_SAFE_UINT_MAX: u64 = 9_007_199_254_740_991;
/// Profundidade máxima de aninhamento JSON para prevenir exaustão de pilha.
pub const AOS_JSON_C14N_1_MAX_DEPTH: usize = 64;

/// Prefixo mágico do preimage binário de assinatura (`ASCII("AOS-SIG-PREIMAGE-V1") || 0x00`).
pub const AOS_SIG_PREIMAGE_MAGIC: &[u8] = b"AOS-SIG-PREIMAGE-V1\0";
/// Domínio normativo do manifesto de adapter UCF.
pub const AOS_UCF_ADAPTER_MANIFEST_DOMAIN: &str = "ARKHE-OS:AOS-UCF-ADAPTER-MANIFEST";
/// Versão do contrato do manifesto UCF.
pub const AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION: &str = "0.1.0";
/// Contexto FIPS 204 (ML-DSA-65) não vazio e separado por domínio.
pub const AOS_JSON_C14N_1_FIPS204_CONTEXT: &[u8] = b"ARKHE-OS:AOS-UCF-ADAPTER-MANIFEST:v0.1.0";
/// Checksum SHA-256 auxiliar do vetor de referência de preimage de 103 bytes (`ED25519` + `C14N-V01`).
pub const AOS_JSON_C14N_1_REF_PREIMAGE_103B_SHA256: &str =
    "cca18e5dc552277ff5770eccaa3a3d87229006c698d8ab76466fece4e1565d6e";

/// Campos de envelope proibidos dentro do payload de manifesto (`C14N-T21`).
pub const FORBIDDEN_ENVELOPE_PAYLOAD_FIELDS: &[&str] = &[
    "integrity",
    "signature",
    "payload_digest",
    "homologation_state",
    "registry_internal_state",
];

/// Taxonomia de erros fail-closed do perfil `AOS-JSON-C14N-1`.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum AosJsonC14nError {
    #[error("REJECTED_INVALID_UTF8: entrada não é UTF-8 estrito: {detail}")]
    InvalidUtf8 { detail: String },

    #[error("REJECTED_UTF8_BOM: BOM UTF-8 (U+FEFF) é proibido sob AOS-JSON-C14N-1")]
    Utf8BomForbidden,

    #[error("REJECTED_EMPTY_INPUT: entrada JSON vazia")]
    EmptyInput,

    #[error("REJECTED_MAX_DEPTH_EXCEEDED: profundidade JSON excede o limite de {max}")]
    MaxDepthExceeded { max: usize },

    #[error("REJECTED_JSON_SYNTAX: erro sintático na posição {offset}: {detail}")]
    JsonSyntax { offset: usize, detail: String },

    #[error("REJECTED_TRAILING_DATA: bytes excedentes após o valor JSON raiz na posição {offset}")]
    TrailingData { offset: usize },

    #[error("REJECTED_ROOT_MUST_BE_OBJECT: o manifesto JSON raiz deve ser um objeto")]
    RootMustBeObject,

    #[error(
        "REJECTED_LONE_SURROGATE: surrogate UTF-16 isolado (U+{code_unit:04X}) na posição {offset}"
    )]
    LoneSurrogate { offset: usize, code_unit: u16 },

    #[error("REJECTED_NON_NFC_STRING: string fora de Unicode 18.0.0 NFC em '{path}'")]
    RejectedNonNfcString { path: String },

    #[error("REJECTED_DUPLICATE_KEY: chave duplicada '{key}' em '{path}'")]
    RejectedDuplicateKey { path: String, key: String },

    #[error("REJECTED_NEGATIVE_OR_NEG_ZERO: número negativo ou -0 proibido em '{path}': {token}")]
    RejectedNegativeOrNegZero { path: String, token: String },

    #[error(
        "REJECTED_FLOAT_OR_EXPONENT: número decimal ou exponencial proibido em '{path}': {token}"
    )]
    RejectedFloatOrExponent { path: String, token: String },

    #[error("REJECTED_LEADING_ZERO_NUMBER: zero à esquerda proibido em '{path}': {token}")]
    RejectedLeadingZeroNumber { path: String, token: String },

    #[error(
        "REJECTED_INTEGER_OUT_OF_SAFE_RANGE: inteiro fora de [0..9007199254740991] em '{path}': {token}"
    )]
    RejectedIntegerOutOfSafeRange { path: String, token: String },

    #[error(
        "REJECTED_NON_FINITE_NUMBER: literal numérico não finito proibido em '{path}': {token}"
    )]
    RejectedNonFiniteNumber { path: String, token: String },

    #[error(
        "REJECTED_DUPLICATE_SET_MEMBER: membro duplicado '{key}' em array conjunto '{pointer}'"
    )]
    RejectedDuplicateSetMember { pointer: String, key: String },

    #[error(
        "REJECTED_INVALID_SET_ELEMENT: elemento inválido em array conjunto '{pointer}': {detail}"
    )]
    RejectedInvalidSetElement { pointer: String, detail: String },

    #[error(
        "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD: campo de envelope '{field}' proibido dentro do payload"
    )]
    RejectedEnvelopeFieldInPayload { field: String },

    #[error("REJECTED_INVALID_EXTENSION_NAMESPACE: namespace de extensão inválido '{namespace}'")]
    RejectedInvalidExtensionNamespace { namespace: String },

    #[error("REJECTED_UNREGISTERED_EXTENSION: extensão não registrada no Extension Registry '{namespace}'")]
    RejectedUnregisteredExtension { namespace: String },

    #[error(
        "REJECTED_UNKNOWN_EXTENSION_VERSION: versão '{version}' não registrada para '{namespace}'"
    )]
    RejectedUnknownExtensionVersion { namespace: String, version: String },

    #[error("REJECTED_EXTENSION_SCHEMA_DIGEST_MISMATCH: digest divergente para '{namespace}@{version}': esperado '{expected}', recebido '{actual}'")]
    RejectedExtensionSchemaDigestMismatch {
        namespace: String,
        version: String,
        expected: String,
        actual: String,
    },

    #[error(
        "REJECTED_INVALID_EXTENSION_ENTRY: entrada de extensão inválida '{namespace}': {detail}"
    )]
    RejectedInvalidExtensionEntry { namespace: String, detail: String },

    #[error("REJECTED_UNKNOWN_SIGNATURE_PROFILE: perfil criptográfico desconhecido '{profile}'")]
    RejectedUnknownSignatureProfile { profile: String },

    #[error("REJECTED_INVALID_PREIMAGE_FIELD: campo inválido no preimage '{field}': {detail}")]
    RejectedInvalidPreimageField { field: String, detail: String },

    #[error("REJECTED_INVALID_SIGNATURE: assinatura inválida para perfil '{profile}': {detail}")]
    RejectedInvalidSignature { profile: String, detail: String },

    #[error("REJECTED_CANONICALIZATION_FAILURE: falha na serialização JCS: {detail}")]
    CanonicalizationFailure { detail: String },

    #[error("REJECTED_CONTRACT_VALIDATION_FAILURE: contrato inválido: {detail}")]
    ContractValidationFailure { detail: String },
}

/// Semântica normativa de um array JSON sob `AOS-JSON-C14N-1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArraySemantics {
    /// Sequência ordenada: preserva a ordem original dos elementos.
    Sequence,
    /// Conjunto de strings únicas: rejeita duplicatas e ordena por UTF-16 unsigned (RFC 8785).
    SetStrings,
    /// Conjunto de objetos catalogados identificados por uma chave string única.
    SetCatalogByKey(String),
}

/// Tabela de políticas de arrays mapeadas por padrão de JSON Pointer (suporta wildcard `*`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArrayPolicy {
    rules: BTreeMap<String, ArraySemantics>,
}

impl ArrayPolicy {
    /// Cria uma política vazia (todos os arrays preservam ordem por padrão).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Adiciona ou substitui a regra de semântica de array para um padrão de JSON Pointer.
    #[must_use]
    pub fn with_rule(mut self, pointer_pattern: impl Into<String>, rule: ArraySemantics) -> Self {
        self.rules.insert(pointer_pattern.into(), rule);
        self
    }

    /// Política normativa completa de arrays para `AOS-UCF-ADAPTER-MANIFEST-SCHEMA-v0.2`,
    /// reconciliada com `C14N-B02` (incluindo `/identity_profiles/*/evidence_refs`).
    #[must_use]
    pub fn ucf_adapter_manifest_v02() -> Self {
        let mut policy = Self::empty();
        // Conjuntos de catálogos (objetos ordenados por identificador)
        let catalog_sets = [
            ("/protocol_bindings", "protocol_binding_id"),
            ("/transport_bindings", "transport_binding_id"),
            ("/endpoint_profiles", "endpoint_profile_id"),
            ("/operation_catalog", "operation_id"),
            ("/resource_catalog", "resource_id"),
            ("/risk_profiles", "risk_profile_id"),
            ("/identity_profiles", "identity_profile_id"),
            ("/capability_requirements", "capability_profile_id"),
            ("/evidence_profiles", "evidence_profile_id"),
            ("/declared_constraints", "constraint_id"),
        ];
        for (ptr, key) in catalog_sets {
            policy.rules.insert(
                ptr.to_string(),
                ArraySemantics::SetCatalogByKey(key.to_string()),
            );
        }

        // Conjuntos de strings / enums
        let string_sets = [
            "/adapter_identity/supported_platforms",
            "/endpoint_profiles/*/protocol_binding_ids",
            "/endpoint_profiles/*/transport_binding_ids",
            "/operation_catalog/*/resource_ids",
            "/operation_catalog/*/endpoint_profile_ids",
            "/resource_catalog/*/endpoint_profile_ids",
            "/resource_catalog/*/allowed_operations",
            "/risk_profiles/*/evidence_requirement",
            "/identity_profiles/*/evidence_refs",
            "/identity_profiles/*/evidence_profile_ids",
            "/capability_requirements/*/required_actions",
            "/capability_requirements/*/resource_scope",
            "/capability_requirements/*/approval_requirements",
            "/evidence_profiles/*/required_evidence_types",
            "/conformance_profile/required_test_profile_ids",
            "/conformance_profile/required_evidence_types",
            "/conformance_profile/homologation_scope",
            "/recovery_profile/compensation_operation_ids",
        ];
        for ptr in string_sets {
            policy
                .rules
                .insert(ptr.to_string(), ArraySemantics::SetStrings);
        }

        // Sequências ordenadas (ordem estritamente preservada)
        let sequences = [
            "/operation_catalog/*/side_effects",
            "/operation_catalog/*/preconditions",
            "/operation_catalog/*/postconditions",
            "/resource_catalog/*/resource_constraints",
            "/capability_requirements/*/subject_constraints",
            "/capability_requirements/*/usage_constraints",
            "/evidence_profiles/*/evidence_source_constraints",
        ];
        for ptr in sequences {
            policy
                .rules
                .insert(ptr.to_string(), ArraySemantics::Sequence);
        }
        policy
    }

    /// Resolve a semântica aplicável a um caminho de segmentos JSON Pointer (ex.: `["operation_catalog", "0", "resource_ids"]`).
    #[must_use]
    pub fn resolve(&self, segments: &[String]) -> Option<&ArraySemantics> {
        // 1. Tentativa de correspondência exata
        let exact = format_pointer(segments);
        if let Some(rule) = self.rules.get(&exact) {
            return Some(rule);
        }
        // 2. Correspondência com wildcard `*` para índices numéricos de array
        for (pattern, rule) in &self.rules {
            if pointer_pattern_matches(pattern, segments) {
                return Some(rule);
            }
        }
        None
    }
}

/// Entrada registrada de versão no Extension Registry UCF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionVersionSpec {
    pub schema_digest: String,
    pub array_semantics: BTreeMap<String, ArraySemantics>,
}

/// Registry versionado de extensões permitidas sob `AOS-JSON-C14N-1` (`C14N-B03`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AosUcfExtensionRegistry {
    /// Mapa `namespace -> (extension_version -> ExtensionVersionSpec)`.
    entries: BTreeMap<String, BTreeMap<String, ExtensionVersionSpec>>,
}

impl AosUcfExtensionRegistry {
    /// Carrega e valida estritamente o artefato JSON do Extension Registry, verificando
    /// que todos os namespaces obedecem ao padrão reverso e que cada `schema_digest`
    /// coincide exatamente com o SHA-256 JCS do schema embutido.
    pub fn from_json_str(raw: &str) -> Result<Self, AosJsonC14nError> {
        let root: Value = serde_json::from_str(raw).map_err(|err| {
            AosJsonC14nError::ContractValidationFailure {
                detail: format!("JSON inválido no Extension Registry: {err}"),
            }
        })?;
        let extensions_obj = root
            .get("extensions")
            .and_then(Value::as_object)
            .ok_or_else(|| AosJsonC14nError::ContractValidationFailure {
                detail: "campo obrigatório 'extensions' ausente no Extension Registry".to_string(),
            })?;

        let mut entries = BTreeMap::new();
        for (namespace, ns_val) in extensions_obj {
            if !is_valid_extension_namespace(namespace) {
                return Err(AosJsonC14nError::RejectedInvalidExtensionNamespace {
                    namespace: namespace.clone(),
                });
            }
            let versions_obj = ns_val
                .get("versions")
                .and_then(Value::as_object)
                .ok_or_else(|| AosJsonC14nError::ContractValidationFailure {
                    detail: format!("namespace '{namespace}' sem objeto 'versions'"),
                })?;

            let mut version_map = BTreeMap::new();
            for (version, ver_val) in versions_obj {
                let declared_digest = ver_val
                    .get("schema_digest")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AosJsonC14nError::ContractValidationFailure {
                        detail: format!(
                            "versão '{namespace}@{version}' sem campo string 'schema_digest'"
                        ),
                    })?;
                if !is_valid_sha256_hex_lower(declared_digest) {
                    return Err(AosJsonC14nError::ContractValidationFailure {
                        detail: format!(
                            "schema_digest inválido em '{namespace}@{version}': '{declared_digest}'"
                        ),
                    });
                }
                let schema_val = ver_val.get("schema").ok_or_else(|| {
                    AosJsonC14nError::ContractValidationFailure {
                        detail: format!("versão '{namespace}@{version}' sem objeto 'schema'"),
                    }
                })?;
                let schema_jcs = canonical_jcs_bytes(schema_val).map_err(|err| {
                    AosJsonC14nError::ContractValidationFailure {
                        detail: format!(
                            "falha ao canonicalizar schema de '{namespace}@{version}': {err}"
                        ),
                    }
                })?;
                let computed_digest = sha256_bytes_hex(&schema_jcs);
                if computed_digest != declared_digest {
                    return Err(AosJsonC14nError::RejectedExtensionSchemaDigestMismatch {
                        namespace: namespace.clone(),
                        version: version.clone(),
                        expected: declared_digest.to_string(),
                        actual: computed_digest,
                    });
                }

                let mut array_semantics = BTreeMap::new();
                if let Some(arr_map) = ver_val.get("array_semantics").and_then(Value::as_object) {
                    for (ptr, rule_val) in arr_map {
                        let kind =
                            rule_val
                                .get("kind")
                                .and_then(Value::as_str)
                                .ok_or_else(|| AosJsonC14nError::ContractValidationFailure {
                                    detail: format!(
                                    "array_semantics '{ptr}' em '{namespace}@{version}' sem 'kind'"
                                ),
                                })?;
                        let sem = match kind {
                            "sequence" => ArraySemantics::Sequence,
                            "set_strings" => ArraySemantics::SetStrings,
                            "set_catalog" => {
                                let sort_key = rule_val
                                    .get("sort_key")
                                    .and_then(Value::as_str)
                                    .ok_or_else(|| AosJsonC14nError::ContractValidationFailure {
                                        detail: format!(
                                            "set_catalog '{ptr}' em '{namespace}@{version}' sem 'sort_key'"
                                        ),
                                    })?;
                                ArraySemantics::SetCatalogByKey(sort_key.to_string())
                            }
                            other => {
                                return Err(AosJsonC14nError::ContractValidationFailure {
                                    detail: format!(
                                        "tipo de array_semantics desconhecido '{other}' em '{namespace}@{version}'"
                                    ),
                                });
                            }
                        };
                        array_semantics.insert(ptr.clone(), sem);
                    }
                }

                version_map.insert(
                    version.clone(),
                    ExtensionVersionSpec {
                        schema_digest: declared_digest.to_string(),
                        array_semantics,
                    },
                );
            }
            entries.insert(namespace.clone(), version_map);
        }

        Ok(Self { entries })
    }

    /// Resolve uma entrada de extensão validando namespace, versão e `schema_digest`.
    pub fn resolve_extension(
        &self,
        namespace: &str,
        version: &str,
        schema_digest: &str,
    ) -> Result<&ExtensionVersionSpec, AosJsonC14nError> {
        if !is_valid_extension_namespace(namespace) {
            return Err(AosJsonC14nError::RejectedInvalidExtensionNamespace {
                namespace: namespace.to_string(),
            });
        }
        let versions = self.entries.get(namespace).ok_or_else(|| {
            AosJsonC14nError::RejectedUnregisteredExtension {
                namespace: namespace.to_string(),
            }
        })?;
        let spec = versions.get(version).ok_or_else(|| {
            AosJsonC14nError::RejectedUnknownExtensionVersion {
                namespace: namespace.to_string(),
                version: version.to_string(),
            }
        })?;
        if spec.schema_digest != schema_digest {
            return Err(AosJsonC14nError::RejectedExtensionSchemaDigestMismatch {
                namespace: namespace.to_string(),
                version: version.to_string(),
                expected: spec.schema_digest.clone(),
                actual: schema_digest.to_string(),
            });
        }
        Ok(spec)
    }
}

/// Opções de execução do pipeline `AOS-JSON-C14N-1`.
#[derive(Debug, Clone)]
pub struct CanonicalizeOptions {
    /// Exige que o valor JSON raiz seja um objeto (obrigatório para manifestos; `false` para vetor de catálogo `C14N-V08`).
    pub require_root_object: bool,
    /// Rejeita campos de envelope (`integrity`, `signature`, `payload_digest`, etc.) na raiz (`C14N-T21`).
    pub reject_envelope_fields_in_root: bool,
    /// Política normativa de arrays (conjuntos vs. sequências).
    pub array_policy: ArrayPolicy,
    /// Registry de extensões (quando presente, valida `/extensions/*` fail-closed).
    pub extension_registry: Option<AosUcfExtensionRegistry>,
}

impl Default for CanonicalizeOptions {
    fn default() -> Self {
        Self {
            require_root_object: true,
            reject_envelope_fields_in_root: true,
            array_policy: ArrayPolicy::empty(),
            extension_registry: None,
        }
    }
}

/// Saída determinística da canonicalização `AOS-JSON-C14N-1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalJsonOutput {
    pub bytes: Vec<u8>,
    pub utf8: String,
    pub sha256_hex: String,
    pub sha256_bytes: [u8; 32],
}

/// Perfis criptográficos fechados aceitos por `AOS-JSON-C14N-1` (`C14N-B11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureProfile {
    Ed25519,
    MlDsa65,
    HybridEd25519MlDsa65,
}

impl SignatureProfile {
    /// Identificador ASCII canônico exato do perfil.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::MlDsa65 => "ML_DSA_65",
            Self::HybridEd25519MlDsa65 => "HYBRID_ED25519_ML_DSA_65",
        }
    }

    /// Interpreta estritamente o identificador do perfil (sem aliases nem variações de caixa).
    pub fn parse_strict(raw: &str) -> Result<Self, AosJsonC14nError> {
        match raw {
            "ED25519" => Ok(Self::Ed25519),
            "ML_DSA_65" => Ok(Self::MlDsa65),
            "HYBRID_ED25519_ML_DSA_65" => Ok(Self::HybridEd25519MlDsa65),
            other => Err(AosJsonC14nError::RejectedUnknownSignatureProfile {
                profile: other.to_string(),
            }),
        }
    }
}

/// Compara duas strings segundo a ordem de unidades UTF-16 unsigned da RFC 8785 §3.2.3
/// (estritamente independente de locale).
#[must_use]
pub fn cmp_rfc8785_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Faz o parsing estrito fail-closed de bytes UTF-8 sob as regras lexicais e Unicode 18.0.0
/// NFC de `AOS-JSON-C14N-1`.
pub fn parse_aos_json_c14n_1_bytes(
    raw: &[u8],
    require_root_object: bool,
) -> Result<Value, AosJsonC14nError> {
    let text = std::str::from_utf8(raw).map_err(|err| AosJsonC14nError::InvalidUtf8 {
        detail: err.to_string(),
    })?;
    if text.starts_with('\u{FEFF}') {
        return Err(AosJsonC14nError::Utf8BomForbidden);
    }
    if text.trim().is_empty() {
        return Err(AosJsonC14nError::EmptyInput);
    }

    let mut parser = StrictJsonParser::new(text);
    parser.skip_ws();
    let value = parser.parse_value("$", 0)?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(AosJsonC14nError::TrailingData { offset: parser.pos });
    }
    if require_root_object && !value.is_object() {
        return Err(AosJsonC14nError::RootMustBeObject);
    }
    Ok(value)
}

/// Executa o pipeline completo `AOS-JSON-C14N-1`:
/// 1. Parsing UTF-8 estrito + rejeição de chaves duplicadas, não-NFC e números fora de `[0..2^53-1]`;
/// 2. Rejeição opcional de campos de envelope na raiz (`C14N-T21`);
/// 3. Validação fail-closed de extensões registradas no `Extension Registry` (quando presente);
/// 4. Projeção canônica de arrays (detecção de duplicatas em conjuntos + ordenação UTF-16, preservando sequências);
/// 5. Serialização JCS RFC 8785 via `usf_contracts::canon::canonical_jcs_bytes`;
/// 6. Cálculo do digest SHA-256 (32 bytes + 64 hex minúsculos).
pub fn canonicalize_aos_json_c14n_1(
    raw: &[u8],
    opts: &CanonicalizeOptions,
) -> Result<CanonicalJsonOutput, AosJsonC14nError> {
    let mut value = parse_aos_json_c14n_1_bytes(raw, opts.require_root_object)?;

    if opts.reject_envelope_fields_in_root {
        if let Some(root_map) = value.as_object() {
            for forbidden in FORBIDDEN_ENVELOPE_PAYLOAD_FIELDS {
                if root_map.contains_key(*forbidden) {
                    return Err(AosJsonC14nError::RejectedEnvelopeFieldInPayload {
                        field: (*forbidden).to_string(),
                    });
                }
            }
        }
    }

    // Constrói mapa de regras de arrays das extensões registradas e valida cada entrada em `/extensions`.
    let mut extension_array_rules: BTreeMap<String, BTreeMap<String, ArraySemantics>> =
        BTreeMap::new();
    if let Some(extensions_val) = value.as_object().and_then(|m| m.get("extensions")) {
        let extensions_map = extensions_val.as_object().ok_or_else(|| {
            AosJsonC14nError::RejectedInvalidExtensionEntry {
                namespace: "extensions".to_string(),
                detail: "campo 'extensions' deve ser um objeto JSON".to_string(),
            }
        })?;
        if !extensions_map.is_empty() {
            let registry = opts.extension_registry.as_ref().ok_or_else(|| {
                AosJsonC14nError::RejectedUnregisteredExtension {
                    namespace: extensions_map
                        .keys()
                        .next()
                        .cloned()
                        .unwrap_or_else(|| "unknown".to_string()),
                }
            })?;
            for (namespace, entry_val) in extensions_map {
                let entry_obj = entry_val.as_object().ok_or_else(|| {
                    AosJsonC14nError::RejectedInvalidExtensionEntry {
                        namespace: namespace.clone(),
                        detail: "valor da extensão deve ser objeto com extension_version, schema_digest e data".to_string(),
                    }
                })?;
                let ext_version = entry_obj
                    .get("extension_version")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AosJsonC14nError::RejectedInvalidExtensionEntry {
                        namespace: namespace.clone(),
                        detail: "campo string 'extension_version' ausente".to_string(),
                    })?;
                let schema_digest = entry_obj
                    .get("schema_digest")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AosJsonC14nError::RejectedInvalidExtensionEntry {
                        namespace: namespace.clone(),
                        detail: "campo string 'schema_digest' ausente".to_string(),
                    })?;
                if !entry_obj.contains_key("data") {
                    return Err(AosJsonC14nError::RejectedInvalidExtensionEntry {
                        namespace: namespace.clone(),
                        detail: "campo 'data' ausente na entrada de extensão".to_string(),
                    });
                }
                for key in entry_obj.keys() {
                    if !matches!(key.as_str(), "extension_version" | "schema_digest" | "data") {
                        return Err(AosJsonC14nError::RejectedInvalidExtensionEntry {
                            namespace: namespace.clone(),
                            detail: format!("campo desconhecido '{key}' no envelope de extensão"),
                        });
                    }
                }
                let spec = registry.resolve_extension(namespace, ext_version, schema_digest)?;
                extension_array_rules.insert(namespace.clone(), spec.array_semantics.clone());
            }
        }
    }

    let mut path_segments = Vec::new();
    project_canonical_arrays(
        &mut value,
        &mut path_segments,
        &opts.array_policy,
        &extension_array_rules,
    )?;

    let bytes =
        canonical_jcs_bytes(&value).map_err(|err| AosJsonC14nError::CanonicalizationFailure {
            detail: err.to_string(),
        })?;
    let utf8 = String::from_utf8(bytes.clone()).map_err(|err| {
        AosJsonC14nError::CanonicalizationFailure {
            detail: err.to_string(),
        }
    })?;
    let sha256_hex = sha256_bytes_hex(&bytes);
    let mut sha256_bytes = [0u8; 32];
    hex::decode_to_slice(&sha256_hex, &mut sha256_bytes).map_err(|err| {
        AosJsonC14nError::CanonicalizationFailure {
            detail: err.to_string(),
        }
    })?;

    Ok(CanonicalJsonOutput {
        bytes,
        utf8,
        sha256_hex,
        sha256_bytes,
    })
}

/// Constrói o preimage binário normativo de assinatura sob `AOS-JSON-C14N-1`:
/// `MAGIC || U16BE(len(DOMAIN)) || DOMAIN || U16BE(len(SIGNATURE_PROFILE)) || SIGNATURE_PROFILE || U16BE(len(CONTRACT_VERSION)) || CONTRACT_VERSION || PAYLOAD_DIGEST_32_BYTES`.
pub fn build_signature_preimage(
    domain: &str,
    profile: SignatureProfile,
    contract_version: &str,
    payload_digest: &[u8; 32],
) -> Result<Vec<u8>, AosJsonC14nError> {
    validate_ascii_preimage_field("domain", domain)?;
    let profile_str = profile.as_str();
    validate_ascii_preimage_field("signature_profile", profile_str)?;
    validate_ascii_preimage_field("contract_version", contract_version)?;

    let domain_len = u16::try_from(domain.len()).map_err(|_| {
        AosJsonC14nError::RejectedInvalidPreimageField {
            field: "domain".to_string(),
            detail: "comprimento excede u16".to_string(),
        }
    })?;
    let profile_len = u16::try_from(profile_str.len()).map_err(|_| {
        AosJsonC14nError::RejectedInvalidPreimageField {
            field: "signature_profile".to_string(),
            detail: "comprimento excede u16".to_string(),
        }
    })?;
    let version_len = u16::try_from(contract_version.len()).map_err(|_| {
        AosJsonC14nError::RejectedInvalidPreimageField {
            field: "contract_version".to_string(),
            detail: "comprimento excede u16".to_string(),
        }
    })?;

    let total_len = AOS_SIG_PREIMAGE_MAGIC.len()
        + 2
        + domain.len()
        + 2
        + profile_str.len()
        + 2
        + contract_version.len()
        + 32;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(AOS_SIG_PREIMAGE_MAGIC);
    out.extend_from_slice(&domain_len.to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&profile_len.to_be_bytes());
    out.extend_from_slice(profile_str.as_bytes());
    out.extend_from_slice(&version_len.to_be_bytes());
    out.extend_from_slice(contract_version.as_bytes());
    out.extend_from_slice(payload_digest);
    Ok(out)
}

/// Assina deterministicamente um preimage com PureEdDSA Ed25519 (RFC 8032).
#[must_use]
pub fn sign_ed25519_preimage(seed: &[u8; 32], preimage: &[u8]) -> ([u8; 32], [u8; 64]) {
    let sk = EdSigningKey::from_bytes(seed);
    let pk = sk.verifying_key().to_bytes();
    let sig = sk.sign(preimage).to_bytes();
    (pk, sig)
}

/// Verifica estritamente (fail-closed) uma assinatura PureEdDSA Ed25519 sobre o preimage completo.
pub fn verify_ed25519_preimage(
    public_key: &[u8; 32],
    preimage: &[u8],
    signature: &[u8; 64],
) -> Result<(), AosJsonC14nError> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(public_key).map_err(|err| {
        AosJsonC14nError::RejectedInvalidSignature {
            profile: SignatureProfile::Ed25519.as_str().to_string(),
            detail: format!("chave pública Ed25519 inválida: {err}"),
        }
    })?;
    let sig = EdSignature::from_bytes(signature);
    vk.verify_strict(preimage, &sig)
        .map_err(|err| AosJsonC14nError::RejectedInvalidSignature {
            profile: SignatureProfile::Ed25519.as_str().to_string(),
            detail: err.to_string(),
        })
}

/// Assina deterministicamente um preimage com ML-DSA-65 (FIPS 204) usando o contexto canônico
/// `AOS_JSON_C14N_1_FIPS204_CONTEXT`.
pub fn sign_ml_dsa_65_preimage(
    seed: &[u8; 32],
    preimage: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AosJsonC14nError> {
    let (pk, sk) = keygen_ml_dsa_65_from_seed(seed);
    let sig = sk
        .sign_deterministic(preimage, AOS_JSON_C14N_1_FIPS204_CONTEXT)
        .map_err(|err| AosJsonC14nError::RejectedInvalidSignature {
            profile: SignatureProfile::MlDsa65.as_str().to_string(),
            detail: err.to_string(),
        })?;
    Ok((pk.to_bytes().to_vec(), sig.to_vec()))
}

/// Verifica estritamente (fail-closed) uma assinatura ML-DSA-65 (FIPS 204) sobre o preimage
/// usando o contexto canônico `AOS_JSON_C14N_1_FIPS204_CONTEXT`.
pub fn verify_ml_dsa_65_preimage(
    public_key: &[u8],
    preimage: &[u8],
    signature: &[u8],
) -> Result<(), AosJsonC14nError> {
    if public_key.len() != ML_DSA_65_PK_LEN {
        return Err(AosJsonC14nError::RejectedInvalidSignature {
            profile: SignatureProfile::MlDsa65.as_str().to_string(),
            detail: format!(
                "tamanho inválido da chave pública ML-DSA-65: esperado {ML_DSA_65_PK_LEN}, recebido {}",
                public_key.len()
            ),
        });
    }
    if signature.len() != ML_DSA_65_SIG_LEN {
        return Err(AosJsonC14nError::RejectedInvalidSignature {
            profile: SignatureProfile::MlDsa65.as_str().to_string(),
            detail: format!(
                "tamanho inválido da assinatura ML-DSA-65: esperado {ML_DSA_65_SIG_LEN}, recebido {}",
                signature.len()
            ),
        });
    }
    verify_ml_dsa_65(
        public_key,
        preimage,
        signature,
        AOS_JSON_C14N_1_FIPS204_CONTEXT,
    )
    .map_err(|err| AosJsonC14nError::RejectedInvalidSignature {
        profile: SignatureProfile::MlDsa65.as_str().to_string(),
        detail: err.to_string(),
    })
}

/// Verifica o perfil híbrido `HYBRID_ED25519_ML_DSA_65`: ambas as assinaturas (Ed25519 e ML-DSA-65)
/// sobre o mesmo preimage são obrigatórias; ausência ou falha de qualquer componente resulta em rejeição.
pub fn verify_hybrid_preimage(
    ed25519_pk: Option<&[u8; 32]>,
    ed25519_sig: Option<&[u8; 64]>,
    ml_dsa_65_pk: Option<&[u8]>,
    ml_dsa_65_sig: Option<&[u8]>,
    preimage: &[u8],
) -> Result<(), AosJsonC14nError> {
    let ed_pk = ed25519_pk.ok_or_else(|| AosJsonC14nError::RejectedInvalidSignature {
        profile: SignatureProfile::HybridEd25519MlDsa65.as_str().to_string(),
        detail: "chave pública Ed25519 ausente no perfil híbrido".to_string(),
    })?;
    let ed_sig = ed25519_sig.ok_or_else(|| AosJsonC14nError::RejectedInvalidSignature {
        profile: SignatureProfile::HybridEd25519MlDsa65.as_str().to_string(),
        detail: "assinatura Ed25519 ausente no perfil híbrido".to_string(),
    })?;
    let mldsa_pk = ml_dsa_65_pk.ok_or_else(|| AosJsonC14nError::RejectedInvalidSignature {
        profile: SignatureProfile::HybridEd25519MlDsa65.as_str().to_string(),
        detail: "chave pública ML-DSA-65 ausente no perfil híbrido".to_string(),
    })?;
    let mldsa_sig = ml_dsa_65_sig.ok_or_else(|| AosJsonC14nError::RejectedInvalidSignature {
        profile: SignatureProfile::HybridEd25519MlDsa65.as_str().to_string(),
        detail: "assinatura ML-DSA-65 ausente no perfil híbrido".to_string(),
    })?;

    verify_ed25519_preimage(ed_pk, preimage, ed_sig).map_err(|err| {
        AosJsonC14nError::RejectedInvalidSignature {
            profile: SignatureProfile::HybridEd25519MlDsa65.as_str().to_string(),
            detail: format!("componente Ed25519 rejeitado: {err}"),
        }
    })?;
    verify_ml_dsa_65_preimage(mldsa_pk, preimage, mldsa_sig).map_err(|err| {
        AosJsonC14nError::RejectedInvalidSignature {
            profile: SignatureProfile::HybridEd25519MlDsa65.as_str().to_string(),
            detail: format!("componente ML-DSA-65 rejeitado: {err}"),
        }
    })?;
    Ok(())
}

/// Valida o arquivo de contrato `docs/contracts/AOS-JSON-C14N-1-PROFILE.json`.
pub fn validate_aos_json_c14n_1_profile_contract(raw: &str) -> Result<Value, AosJsonC14nError> {
    let doc: Value =
        serde_json::from_str(raw).map_err(|err| AosJsonC14nError::ContractValidationFailure {
            detail: format!("JSON inválido no contrato de perfil: {err}"),
        })?;
    let check_str = |ptr: &str, expected: &str| -> Result<(), AosJsonC14nError> {
        let actual = doc.pointer(ptr).and_then(Value::as_str);
        if actual != Some(expected) {
            return Err(AosJsonC14nError::ContractValidationFailure {
                detail: format!(
                    "campo '{ptr}' divergente: esperado '{expected}', recebido {actual:?}"
                ),
            });
        }
        Ok(())
    };
    check_str("/profile_id", AOS_JSON_C14N_1_PROFILE_ID)?;
    check_str("/unicode_policy/pinned_version/rust_embedded", "18.0.0")?;
    check_str(
        "/unicode_policy/pinned_version/common_cross_language",
        "15.0.0",
    )?;
    check_str("/unicode_policy/pinned_version/original_spec", "18.0.0")?;
    check_str("/unicode_policy/pinned_version/adr_ref", "ADR-AOS-C14N-001")?;
    check_str("/unicode_policy/normalization_form", "NFC")?;
    check_str("/unicode_policy/rejection_code", "REJECTED_NON_NFC_STRING")?;

    let req_str = |ptr: &str| -> Result<&str, AosJsonC14nError> {
        doc.pointer(ptr).and_then(Value::as_str).ok_or_else(|| {
            AosJsonC14nError::ContractValidationFailure {
                detail: format!("campo obrigatório '{ptr}' ausente ou não string"),
            }
        })
    };

    let common_ver = req_str("/unicode_policy/pinned_version/common_cross_language")?;
    let rust_embedded_ver = req_str("/unicode_policy/pinned_version/rust_embedded")?;
    let pinned_gov_status = req_str("/unicode_policy/pinned_version/governance_status")?;
    let top_unicode_ver = req_str("/unicode_version")?;
    let rust_lib_embedded = req_str("/unicode_policy/rust_library/embedded_unicode_version")?;
    let adr_common_ver = req_str("/adr/pinned_common_unicode_version")?;
    let adr_gov_status = req_str("/adr/governance_status")?;

    if top_unicode_ver != common_ver || adr_common_ver != common_ver {
        return Err(AosJsonC14nError::ContractValidationFailure {
            detail: format!(
                "divergência de versão Unicode comum: unicode_version='{top_unicode_ver}', adr.pinned_common_unicode_version='{adr_common_ver}', unicode_policy.pinned_version.common_cross_language='{common_ver}'"
            ),
        });
    }
    if rust_lib_embedded != rust_embedded_ver {
        return Err(AosJsonC14nError::ContractValidationFailure {
            detail: format!(
                "divergência de versão Unicode Rust embutida: rust_library.embedded_unicode_version='{rust_lib_embedded}', unicode_policy.pinned_version.rust_embedded='{rust_embedded_ver}'"
            ),
        });
    }
    if pinned_gov_status != adr_gov_status {
        return Err(AosJsonC14nError::ContractValidationFailure {
            detail: format!(
                "divergência de governance_status: unicode_policy.pinned_version.governance_status='{pinned_gov_status}', adr.governance_status='{adr_gov_status}'"
            ),
        });
    }

    let b01_status = req_str("/blockers_status/C14N-B01/status")?;
    let b12_status = req_str("/blockers_status/C14N-B12/status")?;
    let fixture_generation = req_str("/epistemic_state/fixture_generation")?;
    let freeze_state = req_str("/epistemic_state/freeze")?;

    if fixture_generation == "NOT_AUTHORIZED"
        && (b12_status.contains("UNLOCKED")
            || b12_status.contains("AUTHORIZED")
            || !b12_status.starts_with("BLOCKED_"))
    {
        return Err(AosJsonC14nError::ContractValidationFailure {
            detail: format!(
                "contradição fail-closed: blockers_status.C14N-B12.status='{b12_status}' diverge de epistemic_state.fixture_generation='{fixture_generation}'"
            ),
        });
    }

    if adr_gov_status.contains("PENDING") {
        if b01_status == "CLOSED_VERIFIED" || !b01_status.contains("PENDING") {
            return Err(AosJsonC14nError::ContractValidationFailure {
                detail: format!(
                    "contradição fail-closed: blockers_status.C14N-B01.status='{b01_status}' não pode constar como fechado enquanto adr.governance_status='{adr_gov_status}'"
                ),
            });
        }
        if fixture_generation != "NOT_AUTHORIZED" || freeze_state != "NOT_AUTHORIZED" {
            return Err(AosJsonC14nError::ContractValidationFailure {
                detail: format!(
                    "contradição fail-closed: fixture_generation='{fixture_generation}' e freeze='{freeze_state}' devem permanecer NOT_AUTHORIZED enquanto adr.governance_status='{adr_gov_status}'"
                ),
            });
        }
    }
    check_str(
        "/signature_preimage_framing/domain_ascii",
        AOS_UCF_ADAPTER_MANIFEST_DOMAIN,
    )?;
    check_str(
        "/signature_preimage_framing/contract_version_ascii",
        AOS_UCF_ADAPTER_MANIFEST_CONTRACT_VERSION,
    )?;
    check_str(
        "/preimage_103b_reference_vector/preimage_sha256_aux_checksum",
        AOS_JSON_C14N_1_REF_PREIMAGE_103B_SHA256,
    )?;

    let max_val = doc
        .pointer("/numeric_domain/max_value")
        .and_then(Value::as_u64);
    if max_val != Some(AOS_JSON_C14N_1_SAFE_UINT_MAX) {
        return Err(AosJsonC14nError::ContractValidationFailure {
            detail: format!(
                "numeric_domain.max_value divergente: esperado {AOS_JSON_C14N_1_SAFE_UINT_MAX}, recebido {max_val:?}"
            ),
        });
    }

    let has_evidence_refs = doc
        .pointer("/array_semantics/set_arrays")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|entry| {
                entry.get("pointer").and_then(Value::as_str)
                    == Some("/identity_profiles/*/evidence_refs")
            })
        });
    if !has_evidence_refs {
        return Err(AosJsonC14nError::ContractValidationFailure {
            detail: "pointer reconciliado '/identity_profiles/*/evidence_refs' ausente em array_semantics.set_arrays".to_string(),
        });
    }

    Ok(doc)
}

// =============================================================================
// Projeção canônica de arrays e utilitários internos
// =============================================================================

fn project_canonical_arrays(
    value: &mut Value,
    segments: &mut Vec<String>,
    policy: &ArrayPolicy,
    extension_array_rules: &BTreeMap<String, BTreeMap<String, ArraySemantics>>,
) -> Result<(), AosJsonC14nError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                segments.push(k.clone());
                project_canonical_arrays(v, segments, policy, extension_array_rules)?;
                segments.pop();
            }
        }
        Value::Array(items) => {
            // Primeiro processa recursivamente os filhos.
            for (idx, item) in items.iter_mut().enumerate() {
                segments.push(idx.to_string());
                project_canonical_arrays(item, segments, policy, extension_array_rules)?;
                segments.pop();
            }

            // Resolve política: extensão registrada (se estiver sob /extensions/<ns>/data/...) ou tabela principal.
            let semantics =
                resolve_effective_array_semantics(segments, policy, extension_array_rules);
            let pointer = format_pointer(segments);
            match semantics {
                ArraySemantics::Sequence => {}
                ArraySemantics::SetStrings => {
                    let mut seen = BTreeSet::new();
                    for item in items.iter() {
                        let s = item.as_str().ok_or_else(|| {
                            AosJsonC14nError::RejectedInvalidSetElement {
                                pointer: pointer.clone(),
                                detail: "array conjunto de strings contém elemento não-string"
                                    .to_string(),
                            }
                        })?;
                        if !seen.insert(s.to_string()) {
                            return Err(AosJsonC14nError::RejectedDuplicateSetMember {
                                pointer,
                                key: s.to_string(),
                            });
                        }
                    }
                    items.sort_by(|a, b| {
                        cmp_rfc8785_utf16(a.as_str().unwrap_or(""), b.as_str().unwrap_or(""))
                    });
                }
                ArraySemantics::SetCatalogByKey(key_field) => {
                    let mut seen = BTreeSet::new();
                    for item in items.iter() {
                        let obj = item.as_object().ok_or_else(|| {
                            AosJsonC14nError::RejectedInvalidSetElement {
                                pointer: pointer.clone(),
                                detail: format!(
                                    "array catálogo por '{key_field}' contém elemento não-objeto"
                                ),
                            }
                        })?;
                        let key_val =
                            obj.get(&key_field).and_then(Value::as_str).ok_or_else(|| {
                                AosJsonC14nError::RejectedInvalidSetElement {
                                    pointer: pointer.clone(),
                                    detail: format!(
                                        "elemento de catálogo sem chave string '{key_field}'"
                                    ),
                                }
                            })?;
                        if !seen.insert(key_val.to_string()) {
                            return Err(AosJsonC14nError::RejectedDuplicateSetMember {
                                pointer,
                                key: key_val.to_string(),
                            });
                        }
                    }
                    items.sort_by(|a, b| {
                        let ka = a
                            .as_object()
                            .and_then(|o| o.get(&key_field))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let kb = b
                            .as_object()
                            .and_then(|o| o.get(&key_field))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        cmp_rfc8785_utf16(ka, kb)
                    });
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn resolve_effective_array_semantics(
    segments: &[String],
    policy: &ArrayPolicy,
    extension_array_rules: &BTreeMap<String, BTreeMap<String, ArraySemantics>>,
) -> ArraySemantics {
    if segments.len() >= 3 && segments[0] == "extensions" && segments[2] == "data" {
        let namespace = &segments[1];
        let rel_segments = &segments[3..];
        let rel_exact = format_pointer(rel_segments);
        if let Some(rules) = extension_array_rules.get(namespace) {
            if let Some(rule) = rules.get(&rel_exact) {
                return rule.clone();
            }
            for (pattern, rule) in rules {
                if pointer_pattern_matches(pattern, rel_segments) {
                    return rule.clone();
                }
            }
        }
        // Regra normativa 6.3: na ausência de declaração explícita, ARRAY_ORDER = PRESERVE.
        return ArraySemantics::Sequence;
    }

    policy
        .resolve(segments)
        .cloned()
        .unwrap_or(ArraySemantics::Sequence)
}

fn format_pointer(segments: &[String]) -> String {
    if segments.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    out
}

fn pointer_pattern_matches(pattern: &str, segments: &[String]) -> bool {
    if pattern.is_empty() {
        return segments.is_empty();
    }
    let Some(stripped) = pattern.strip_prefix('/') else {
        return false;
    };
    let pat_parts: Vec<&str> = stripped.split('/').collect();
    if pat_parts.len() != segments.len() {
        return false;
    }
    pat_parts
        .iter()
        .zip(segments.iter())
        .all(|(p, s)| *p == "*" || *p == s.as_str())
}

fn validate_ascii_preimage_field(field: &str, value: &str) -> Result<(), AosJsonC14nError> {
    if value.is_empty() {
        return Err(AosJsonC14nError::RejectedInvalidPreimageField {
            field: field.to_string(),
            detail: "campo obrigatório vazio".to_string(),
        });
    }
    if !value.is_ascii() || value.as_bytes().contains(&0) {
        return Err(AosJsonC14nError::RejectedInvalidPreimageField {
            field: field.to_string(),
            detail: "campo deve ser ASCII estrito sem byte NUL".to_string(),
        });
    }
    Ok(())
}

/// Verifica se `namespace` segue o padrão de namespace reverso com pelo menos dois segmentos:
/// `^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$`.
#[must_use]
pub fn is_valid_extension_namespace(namespace: &str) -> bool {
    let segments: Vec<&str> = namespace.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|seg| {
        let bytes = seg.as_bytes();
        !bytes.is_empty()
            && bytes[0].is_ascii_lowercase()
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    })
}

fn is_valid_sha256_hex_lower(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// =============================================================================
// Parser JSON lexical estrito (fail-closed) sob AOS-JSON-C14N-1
// =============================================================================

struct StrictJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, path: &str, depth: usize) -> Result<Value, AosJsonC14nError> {
        if depth > AOS_JSON_C14N_1_MAX_DEPTH {
            return Err(AosJsonC14nError::MaxDepthExceeded {
                max: AOS_JSON_C14N_1_MAX_DEPTH,
            });
        }
        self.skip_ws();
        let b = self.peek().ok_or_else(|| AosJsonC14nError::JsonSyntax {
            offset: self.pos,
            detail: "fim inesperado da entrada ao esperar valor JSON".to_string(),
        })?;
        match b {
            b'{' => self.parse_object(path, depth + 1),
            b'[' => self.parse_array(path, depth + 1),
            b'"' => {
                let s = self.parse_string(path)?;
                Ok(Value::String(s))
            }
            b't' => self.parse_literal("true", Value::Bool(true)),
            b'f' => self.parse_literal("false", Value::Bool(false)),
            b'n' => self.parse_literal("null", Value::Null),
            b'-' | b'0'..=b'9' => self.parse_strict_number(path),
            b'N' | b'I' => self.reject_non_finite(path),
            other => Err(AosJsonC14nError::JsonSyntax {
                offset: self.pos,
                detail: format!("caractere inesperado 0x{other:02X}"),
            }),
        }
    }

    fn parse_literal(&mut self, lit: &str, val: Value) -> Result<Value, AosJsonC14nError> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(AosJsonC14nError::JsonSyntax {
                offset: self.pos,
                detail: format!("literal esperado '{lit}'"),
            })
        }
    }

    fn reject_non_finite(&self, path: &str) -> Result<Value, AosJsonC14nError> {
        let rest = &self.src[self.pos..];
        for tok in ["NaN", "Infinity"] {
            if rest.starts_with(tok) {
                return Err(AosJsonC14nError::RejectedNonFiniteNumber {
                    path: path.to_string(),
                    token: tok.to_string(),
                });
            }
        }
        Err(AosJsonC14nError::JsonSyntax {
            offset: self.pos,
            detail: "token inesperado".to_string(),
        })
    }

    fn parse_object(&mut self, path: &str, depth: usize) -> Result<Value, AosJsonC14nError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = Map::new();
        let mut seen = BTreeSet::new();

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(AosJsonC14nError::JsonSyntax {
                    offset: self.pos,
                    detail: "esperada chave string em objeto JSON".to_string(),
                });
            }
            let key = self.parse_string(path)?;
            let child_path = if path == "$" {
                format!("$.{key}")
            } else {
                format!("{path}.{key}")
            };
            if !seen.insert(key.clone()) {
                return Err(AosJsonC14nError::RejectedDuplicateKey {
                    path: path.to_string(),
                    key,
                });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(AosJsonC14nError::JsonSyntax {
                    offset: self.pos,
                    detail: "esperado ':' após chave de objeto".to_string(),
                });
            }
            self.pos += 1;
            let val = self.parse_value(&child_path, depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(AosJsonC14nError::JsonSyntax {
                        offset: self.pos,
                        detail: "esperado ',' ou '}' em objeto JSON".to_string(),
                    });
                }
            }
        }
        Ok(Value::Object(map))
    }

    fn parse_array(&mut self, path: &str, depth: usize) -> Result<Value, AosJsonC14nError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }

        let mut idx = 0usize;
        loop {
            let child_path = format!("{path}[{idx}]");
            let val = self.parse_value(&child_path, depth)?;
            items.push(val);
            idx += 1;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(AosJsonC14nError::JsonSyntax {
                        offset: self.pos,
                        detail: "esperado ',' ou ']' em array JSON".to_string(),
                    });
                }
            }
        }
        Ok(Value::Array(items))
    }

    fn parse_string(&mut self, path: &str) -> Result<String, AosJsonC14nError> {
        self.pos += 1; // '"'
        let mut out = String::new();

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    if !is_nfc(&out) {
                        return Err(AosJsonC14nError::RejectedNonNfcString {
                            path: path.to_string(),
                        });
                    }
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| AosJsonC14nError::JsonSyntax {
                        offset: self.pos,
                        detail: "escape incompleto no final da string".to_string(),
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let esc_offset = self.pos - 2;
                            let code_unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                // High surrogate: deve ser seguido imediatamente por \uDC00..=\uDFFF
                                if !self.src[self.pos..].starts_with("\\u") {
                                    return Err(AosJsonC14nError::LoneSurrogate {
                                        offset: esc_offset,
                                        code_unit,
                                    });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(AosJsonC14nError::LoneSurrogate {
                                        offset: esc_offset,
                                        code_unit,
                                    });
                                }
                                let scalar = 0x10000
                                    + ((u32::from(code_unit - 0xD800)) << 10)
                                    + u32::from(low - 0xDC00);
                                let ch = char::from_u32(scalar).ok_or(
                                    AosJsonC14nError::LoneSurrogate {
                                        offset: esc_offset,
                                        code_unit,
                                    },
                                )?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                return Err(AosJsonC14nError::LoneSurrogate {
                                    offset: esc_offset,
                                    code_unit,
                                });
                            } else {
                                let ch = char::from_u32(u32::from(code_unit)).ok_or(
                                    AosJsonC14nError::JsonSyntax {
                                        offset: esc_offset,
                                        detail: format!("code point inválido U+{code_unit:04X}"),
                                    },
                                )?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(AosJsonC14nError::JsonSyntax {
                                offset: self.pos - 1,
                                detail: format!(
                                    "sequência de escape inválida '\\{}'",
                                    other as char
                                ),
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(AosJsonC14nError::JsonSyntax {
                        offset: self.pos,
                        detail: format!(
                            "caractere de controle não escapado 0x{b:02X} em string JSON"
                        ),
                    });
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                        AosJsonC14nError::JsonSyntax {
                            offset: self.pos,
                            detail: "fim inesperado ao ler caractere UTF-8".to_string(),
                        }
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }

        Err(AosJsonC14nError::JsonSyntax {
            offset: self.pos,
            detail: "string JSON não terminada".to_string(),
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, AosJsonC14nError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(AosJsonC14nError::JsonSyntax {
                offset: self.pos,
                detail: "escape \\uXXXX truncado".to_string(),
            });
        }
        let hex_slice = &self.src[self.pos..self.pos + 4];
        let val = u16::from_str_radix(hex_slice, 16).map_err(|_| AosJsonC14nError::JsonSyntax {
            offset: self.pos,
            detail: format!("dígitos hexadecimais inválidos em escape \\u: '{hex_slice}'"),
        })?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_strict_number(&mut self, path: &str) -> Result<Value, AosJsonC14nError> {
        let start = self.pos;
        if self.src[start..].starts_with("-NaN") || self.src[start..].starts_with("-Infinity") {
            let tok = if self.src[start..].starts_with("-NaN") {
                "-NaN"
            } else {
                "-Infinity"
            };
            return Err(AosJsonC14nError::RejectedNonFiniteNumber {
                path: path.to_string(),
                token: tok.to_string(),
            });
        }

        while let Some(b) = self.peek() {
            if matches!(b, b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let token = &self.src[start..self.pos];
        if token.starts_with('-') {
            return Err(AosJsonC14nError::RejectedNegativeOrNegZero {
                path: path.to_string(),
                token: token.to_string(),
            });
        }
        if token.contains('.') || token.contains('e') || token.contains('E') {
            return Err(AosJsonC14nError::RejectedFloatOrExponent {
                path: path.to_string(),
                token: token.to_string(),
            });
        }
        if token.len() > 1 && token.starts_with('0') {
            return Err(AosJsonC14nError::RejectedLeadingZeroNumber {
                path: path.to_string(),
                token: token.to_string(),
            });
        }
        if !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AosJsonC14nError::JsonSyntax {
                offset: start,
                detail: format!("token numérico inválido: '{token}'"),
            });
        }

        let parsed: u64 =
            token
                .parse()
                .map_err(|_| AosJsonC14nError::RejectedIntegerOutOfSafeRange {
                    path: path.to_string(),
                    token: token.to_string(),
                })?;
        if parsed > AOS_JSON_C14N_1_SAFE_UINT_MAX {
            return Err(AosJsonC14nError::RejectedIntegerOutOfSafeRange {
                path: path.to_string(),
                token: token.to_string(),
            });
        }
        Ok(Value::Number(Number::from(parsed)))
    }
}
