//! `Execution Broker` (`F3`) — emissor exclusivo de `ExecutionContract` (`EC`) autenticado.
//!
//! Enforça:
//! - `USF-I04`: `ExecutionBroker` é o único emissor autorizado de `EC` autenticado.
//! - `USF-I10`: bloqueio explícito de `LAB-10` em escopo `PRODUCTION`.
//! - `USF-I16`: substituição de componente compatível com `PortContract` (`PC`) e `PolicyDecision`.
//! - `SEC-T-012` / `USF-SEC-I01`: validação *fail-closed* de baseline sob `RO_DIGEST_VERIFIED`.
//! - Monotonicidade estrita de `sequence_no`, idempotência e timeout determinístico (`ec.timeout_ms`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arkhe_os_wormgraph::wal::WalConfig;
use arkhe_os_wormgraph::{
    EffectIntentRecord, EffectLedgerError, EffectLedgerPort, EffectState, EffectTransitionRecord,
    IdempotencyMode, SignedOutcomeReport, WormgraphEffectLedger,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::canonical::{canonicalize_struct, sha256_bytes_hex, sha256_digest};
use crate::contracts::{
    check_component_substitution, is_universal_or_wildcard_scope, is_valid_sha256_digest,
    parse_utc_timestamp, EventEnvelope, EvidenceContract, ExecutionContract,
    ExecutionIsolationProfile, ExecutionScope, FhsAccessRequest, FhsMountPolicy, LifecycleRecord,
    LifecycleState, ResourceBudget, SecurityBaselineVerdict, TrustZone, UniversalComponentContract,
    UsfError, SCHEMA_EC_V1, USF_FREEZE_GATE_CODE,
};
pub use crate::contracts::{
    compute_aos_intent_k_idem, AgiProtocolDispatchEnvelope, AgiProtocolVerifier,
    AosCausalityRecord, AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference,
    CausalFrontierRef, CausalOrderBasis, EffectLedgerRef, GenerationFencingGuard,
    HybridLogicalClock, IdempotencyKeyDerivation, IdentityBindingScope, IdentityBindingScopeKind,
    IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus, ProtocolIdentityClaim,
    ProtocolIdentityType, TraceCorrelation, TransactionalOutboxRecord, VerifiedAgiProtocolEnvelope,
    AOS_CAUSALITY_CONTRACT_ID, AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID,
    AOS_CORE_EFFECT_CONTRACT_ID, AOS_CORE_RECOVERY_CONTRACT_ID, AOS_IDENTITY_BINDING_CONTRACT_ID,
    AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
    AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION,
};
use crate::governance::{check_zone_budget, PolicyDecision, PolicyEngine, SettingsIntent};
use crate::security_baseline_eval::enforce_security_baseline_for_boot_policy;

/// Versão normativa do contrato `AOS-AUTH-001` no escopo do Gate G0.
pub const AOS_AUTH_001_VERSION: &str = "AOS-AUTH-001/v0.1.0-rc1";
/// Separador de domínio para cálculo de `arguments_digest` (`AUTH-G0-01`).
pub const AOS_AUTH_001_ARGS_DOMAIN: &str = "AOS-AUTH-001:ARGS:v1";
/// Separador de domínio para assinatura de `AosAuthDecision` (`AUTH-G0-01`).
pub const AOS_AUTH_001_DECISION_DOMAIN: &str = "AOS-AUTH-001:DECISION:v1";
/// Separador de domínio para assinatura de `ApprovalReference` (`AUTH-G0-04`).
pub const AOS_AUTH_001_APPROVAL_DOMAIN: &str = "AOS-AUTH-001:APPROVAL:v1";
/// Separador de domínio para encadeamento de delegação (`AUTH-G0-03`).
pub const AOS_AUTH_001_DELEGATION_DOMAIN: &str = "AOS-AUTH-001:DELEGATION:v1";
/// Separador de domínio para atestação Ed25519 de `ExecutionContract`.
pub const AOS_AUTH_001_EC_DOMAIN: &str = "AOS-AUTH-001:EC:v1";
/// Perfil de canonicalização obrigatório em `AosAuthDecision` (`AUTH-G0-01`).
pub const AOS_AUTH_001_CANONICALIZATION_PROFILE: &str = "RFC8785-JCS:AOS-AUTH-001:ARGS:v1";
/// Status epistêmico no escopo de contrato (nunca `VERIFIED_IN_SCOPE` antes de T4–T6 em `AOS-HW-REF-001`).
pub const AOS_AUTH_001_EPISTEMIC_STATUS: &str = "IMPLEMENTED";
/// Transição atômica única de linearização de `max_uses` (`AUTH-G0-03`).
pub const AOS_AUTH_001_INTENT_TRANSITION: &str = "AUTHORIZED->INTENT_DURABLE";
/// Identificador do controle adversarial `ADV-SA-04` (TOCTOU em revogação W3C Bitstring Status List).
pub const ADV_SA_04_CONTROL_ID: &str = "ADV-SA-04";
/// Código normativo de rejeição quando a capacidade está revogada no instante de uso (`ADV-SA-04`).
pub const AOS_REVOCATION_CODE_REVOKED_AT_USE: &str = "REVOKED_AT_USE";
/// Perfil normativo da W3C Bitstring Status List v1.0 acoplada ao receptor `AOS-AUTH-001`.
pub const W3C_BITSTRING_STATUS_LIST_PROFILE: &str = "W3C-BSL-v1.0:ARKHE-AOS-AUTH-001";
/// Tamanho mínimo normativo da W3C Bitstring Status List v1.0 (16 KiB = 131.072 bits).
pub const W3C_BITSTRING_MIN_BYTES: usize = 16 * 1024;

/// Veredito normativo do contrato `AOS-AUTH-001`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AosAuthVerdict {
    Allow,
    Deny,
    Indeterminate,
}

/// Assinatura criptográfica Ed25519 com `key_id` explícito (`AUTH-G0-01`, `AUTH-G0-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignature {
    pub algorithm: String,
    pub key_id: String,
    pub signature: String,
}

/// Identidade completa de início de processo para mitigar TOCTOU e reuso de PID (`AUTH-G0-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessStartIdentity {
    pub pid: u32,
    pub start_time_ns: u64,
    pub boot_id: String,
    pub uid: u32,
    pub gid: u32,
    pub binary_hash: String,
}

/// Aprovação humana vinculada criptograficamente à tupla de execução (`AUTH-G0-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalReference {
    pub request_id: String,
    pub arguments_digest: String,
    pub target_resource: String,
    pub action: String,
    pub monotonic_deadline_ns: u64,
    pub approver_id: String,
    pub signature: DecisionSignature,
}

/// Capacidade verificável com cadeia de delegação e orçamento de usos (`AUTH-G0-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArkheCapability {
    pub capability_id: String,
    pub capability_digest: String,
    pub issuer_id: String,
    pub subject_id: String,
    pub target_resource: String,
    pub allowed_actions: Vec<String>,
    pub max_uses: u64,
    pub revocation_epoch: u64,
    pub monotonic_deadline_ns: u64,
    pub wall_clock_expires_at: String,
    pub max_wall_clock_skew_ns: u64,
    pub parent_capability_id: Option<String>,
    pub delegation_depth: u32,
    pub max_delegation_depth: u32,
    pub delegation_chain_digest: String,
}

/// Decisão de autorização `AOS-AUTH-001` assinada em Ed25519 (`AUTH-G0-01..04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosAuthDecision {
    pub contract_version: String,
    pub decision_id: String,
    pub request_id: String,
    pub verdict: AosAuthVerdict,
    pub capability_id: String,
    pub capability_digest: String,
    pub revocation_epoch: u64,
    pub nonce: String,
    pub target_resource: String,
    pub action: String,
    pub canonicalization_profile: String,
    pub arguments_digest: String,
    pub process_start_identity: ProcessStartIdentity,
    pub monotonic_deadline_ns: u64,
    pub wall_clock_expires_at: String,
    pub max_wall_clock_skew_ns: u64,
    pub requires_human_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_reference: Option<ApprovalReference>,
    pub decision_signature: DecisionSignature,
}

/// Solicitação de despacho verificada por `ATK-M06` antes de `INTENT_DURABLE` (`AUTH-G0-01..04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosDispatchRequest {
    pub contract_version: String,
    pub request_id: String,
    pub decision_id: String,
    pub capability_id: String,
    pub capability_digest: String,
    pub revocation_epoch: u64,
    pub nonce: String,
    pub target_resource: String,
    pub action: String,
    pub arguments: serde_json::Value,
    pub process_start_identity: ProcessStartIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_reference: Option<ApprovalReference>,
}

/// Reserva atômica gravada no ledger na transição `AUTHORIZED → INTENT_DURABLE` (`AUTH-G0-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentDurableReservation {
    pub transition: String,
    pub capability_id: String,
    pub capability_digest: String,
    pub decision_id: String,
    pub request_id: String,
    pub nonce: String,
    pub use_sequence_token: u64,
    pub max_uses: u64,
    pub arguments_digest: String,
    pub reserved_at_monotonic_ns: u64,
}

/// Lease de capacidade com controle atômico de linearização de `max_uses` (`AUTH-G0-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityLease {
    pub capability: ArkheCapability,
    pub consumed_uses: u64,
}

/// Propósito de status em uma W3C Bitstring Status List v1.0 (`ADV-SA-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BitstringStatusPurpose {
    Revocation,
    Suspension,
}

/// Vínculo normativo entre uma `ArkheCapability` e um índice específico em uma
/// W3C Bitstring Status List v1.0 (`ADV-SA-04` / `P4-R2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitstringStatusBinding {
    pub status_list_id: String,
    pub status_list_index: u32,
    pub status_purpose: BitstringStatusPurpose,
    pub minimum_sequence: u64,
}

impl BitstringStatusBinding {
    /// Valida *fail-closed* os invariantes do vínculo de W3C Bitstring Status List (`ADV-SA-04`).
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.status_list_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "BitstringStatusBinding.status_list_id é obrigatório ({ADV_SA_04_CONTROL_ID})"
                ),
            });
        }
        Ok(())
    }
}

/// Resultado auditável da verificação atômica de revogação na W3C Bitstring Status List (`ADV-SA-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitstringRevocationCheckResult {
    pub status_list_id: String,
    pub status_list_index: u32,
    pub status_purpose: BitstringStatusPurpose,
    pub observed_sequence: u64,
    pub revoked: bool,
}

/// Contrato de verificação atômica de revogação em W3C Bitstring Status List v1.0
/// executado dentro do ponto único de linearização do receptor-alvo (`ADV-SA-04` / `P4-R2`).
pub trait W3cBitstringRevocationVerifier: fmt::Debug + Send + Sync {
    /// Verifica o bit na W3C Bitstring Status List v1.0 (ordenação MSB-first: `0x80 >> (index % 8)`).
    ///
    /// Deve retornar `Err(UsfError::RevokedAtUse { .. })` quando o bit estiver marcado (`1`)
    /// ou erro *fail-closed* se houver divergência de lista/propósito, índice fora da faixa
    /// ou rollback de sequência.
    fn verify_not_revoked_at_use(
        &self,
        capability_id: &str,
        binding: &BitstringStatusBinding,
    ) -> Result<BitstringRevocationCheckResult, UsfError>;
}

/// Estado interno protegido por `RwLock` da W3C Bitstring Status List v1.0 (`ADV-SA-04`).
#[derive(Debug)]
struct BitstringStatusListState {
    bits: Vec<u8>,
    sequence: u64,
}

/// Implementação concorrente em processo único de uma W3C Bitstring Status List v1.0
/// com ordenação MSB-first (`0x80 >> (index % 8)`), tamanho mínimo de 16 KiB (131.072 bits),
/// revogação irreversível e sequência monotônica (`ADV-SA-04` / `P4-R2`).
#[derive(Debug)]
pub struct W3cBitstringStatusList {
    status_list_id: String,
    status_purpose: BitstringStatusPurpose,
    inner: RwLock<BitstringStatusListState>,
}

impl W3cBitstringStatusList {
    /// Cria uma W3C Bitstring Status List v1.0 com o tamanho mínimo normativo (`16 KiB` = `131.072` bits).
    pub fn new(
        status_list_id: impl Into<String>,
        status_purpose: BitstringStatusPurpose,
        initial_sequence: u64,
    ) -> Result<Self, UsfError> {
        Self::with_capacity_bytes(
            status_list_id,
            status_purpose,
            W3C_BITSTRING_MIN_BYTES,
            initial_sequence,
        )
    }

    /// Cria uma W3C Bitstring Status List v1.0 com capacidade explícita em bytes (`>= 16 KiB`).
    pub fn with_capacity_bytes(
        status_list_id: impl Into<String>,
        status_purpose: BitstringStatusPurpose,
        byte_len: usize,
        initial_sequence: u64,
    ) -> Result<Self, UsfError> {
        let status_list_id = status_list_id.into();
        if status_list_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "W3cBitstringStatusList.status_list_id é obrigatório ({ADV_SA_04_CONTROL_ID})"
                ),
            });
        }
        if byte_len < W3C_BITSTRING_MIN_BYTES {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "W3cBitstringStatusList exige ao menos {W3C_BITSTRING_MIN_BYTES} bytes (W3C BSL v1.0, recebido {byte_len}) ({ADV_SA_04_CONTROL_ID})"
                ),
            });
        }
        Ok(Self {
            status_list_id,
            status_purpose,
            inner: RwLock::new(BitstringStatusListState {
                bits: vec![0u8; byte_len],
                sequence: initial_sequence,
            }),
        })
    }

    /// Identificador canônico desta W3C Bitstring Status List.
    pub fn status_list_id(&self) -> &str {
        &self.status_list_id
    }

    /// Propósito normativo (`revocation` ou `suspension`) desta lista.
    pub fn status_purpose(&self) -> BitstringStatusPurpose {
        self.status_purpose
    }

    /// Retorna o número de sequência monotônico atual da lista.
    pub fn sequence(&self) -> Result<u64, UsfError> {
        let guard = self.inner.read().map_err(|_| UsfError::ExecutionFailed {
            detail: format!(
                "W3cBitstringStatusList '{}' corrompida (lock poisoned) ({ADV_SA_04_CONTROL_ID})",
                self.status_list_id
            ),
        })?;
        Ok(guard.sequence)
    }

    /// Consulta de forma *fail-closed* se o bit `index` está marcado (`1`) usando ordenação MSB-first
    /// conforme W3C Bitstring Status List v1.0 (`byte & (0x80 >> (index % 8)) != 0`).
    pub fn is_revoked(&self, index: u32) -> Result<bool, UsfError> {
        let guard = self.inner.read().map_err(|_| UsfError::ExecutionFailed {
            detail: format!(
                "W3cBitstringStatusList '{}' corrompida (lock poisoned) ({ADV_SA_04_CONTROL_ID})",
                self.status_list_id
            ),
        })?;
        let byte_idx = (index as usize) / 8;
        let Some(&byte) = guard.bits.get(byte_idx) else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "índice {index} fora da faixa da W3C Bitstring Status List '{}' ({} bits) ({ADV_SA_04_CONTROL_ID})",
                    self.status_list_id,
                    guard.bits.len().saturating_mul(8)
                ),
            });
        };
        let mask = 0x80u8 >> (index % 8);
        Ok((byte & mask) != 0)
    }

    /// Marca irreversivelmente o bit `index` (`0 -> 1`) e incrementa a sequência monotônica da lista,
    /// retornando a nova sequência.
    pub fn revoke_index(&self, index: u32) -> Result<u64, UsfError> {
        let mut guard = self.inner.write().map_err(|_| UsfError::ExecutionFailed {
            detail: format!(
                "W3cBitstringStatusList '{}' corrompida (lock poisoned) ({ADV_SA_04_CONTROL_ID})",
                self.status_list_id
            ),
        })?;
        let byte_idx = (index as usize) / 8;
        let total_bits = guard.bits.len().saturating_mul(8);
        let next_sequence = guard
            .sequence
            .checked_add(1)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: format!(
                    "overflow de sequência na W3C Bitstring Status List '{}' ({ADV_SA_04_CONTROL_ID})",
                    self.status_list_id
                ),
            })?;
        let Some(byte_ref) = guard.bits.get_mut(byte_idx) else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "índice {index} fora da faixa da W3C Bitstring Status List '{}' ({total_bits} bits) ({ADV_SA_04_CONTROL_ID})",
                    self.status_list_id
                ),
            });
        };
        let mask = 0x80u8 >> (index % 8);
        *byte_ref |= mask;
        guard.sequence = next_sequence;
        Ok(next_sequence)
    }
}

impl W3cBitstringRevocationVerifier for W3cBitstringStatusList {
    fn verify_not_revoked_at_use(
        &self,
        capability_id: &str,
        binding: &BitstringStatusBinding,
    ) -> Result<BitstringRevocationCheckResult, UsfError> {
        binding.validate()?;
        if binding.status_list_id != self.status_list_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "W3C Bitstring Status List divergente para capacidade '{capability_id}': esperado '{}', observado '{}' ({ADV_SA_04_CONTROL_ID})",
                    binding.status_list_id, self.status_list_id
                ),
            });
        }
        if binding.status_purpose != self.status_purpose {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "status_purpose divergente na W3C Bitstring Status List '{}' para capacidade '{capability_id}' ({ADV_SA_04_CONTROL_ID})",
                    self.status_list_id
                ),
            });
        }

        let guard = self.inner.read().map_err(|_| UsfError::ExecutionFailed {
            detail: format!(
                "W3cBitstringStatusList '{}' corrompida (lock poisoned) ({ADV_SA_04_CONTROL_ID})",
                self.status_list_id
            ),
        })?;
        if guard.bits.len() < W3C_BITSTRING_MIN_BYTES {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "W3C Bitstring Status List '{}' abaixo do tamanho mínimo normativo ({} < {W3C_BITSTRING_MIN_BYTES}) ({ADV_SA_04_CONTROL_ID})",
                    self.status_list_id,
                    guard.bits.len()
                ),
            });
        }
        if guard.sequence < binding.minimum_sequence {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "rollback de sequência na W3C Bitstring Status List '{}' rejeitado fail-closed ({} < {}) ({ADV_SA_04_CONTROL_ID})",
                    self.status_list_id, guard.sequence, binding.minimum_sequence
                ),
            });
        }

        let byte_idx = (binding.status_list_index as usize) / 8;
        let Some(&byte) = guard.bits.get(byte_idx) else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "índice {} fora da faixa da W3C Bitstring Status List '{}' ({} bits) ({ADV_SA_04_CONTROL_ID})",
                    binding.status_list_index,
                    self.status_list_id,
                    guard.bits.len().saturating_mul(8)
                ),
            });
        };
        let mask = 0x80u8 >> (binding.status_list_index % 8);
        let revoked = (byte & mask) != 0;
        if revoked {
            return Err(UsfError::RevokedAtUse {
                capability_id: capability_id.to_string(),
                status_list_id: self.status_list_id.clone(),
                bit_index: binding.status_list_index,
                sequence: guard.sequence,
                detail: format!(
                    "bit marcado ({:?}) no perfil {W3C_BITSTRING_STATUS_LIST_PROFILE} ({ADV_SA_04_CONTROL_ID})",
                    self.status_purpose
                ),
            });
        }

        Ok(BitstringRevocationCheckResult {
            status_list_id: self.status_list_id.clone(),
            status_list_index: binding.status_list_index,
            status_purpose: self.status_purpose,
            observed_sequence: guard.sequence,
            revoked: false,
        })
    }
}

/// Interface contratual de verificação e linearização `AOS-AUTH-001` (`ATK-M06`).
pub trait AosAuthContract: Send + Sync {
    /// Verifica `decision` e `dispatch` contra `observed_process` e efetiva a reserva
    /// atômica `AUTHORIZED → INTENT_DURABLE` antes de qualquer despacho.
    fn verify_and_reserve_intent(
        &self,
        decision: &AosAuthDecision,
        dispatch: &AosDispatchRequest,
        observed_process: &ProcessStartIdentity,
    ) -> Result<IntentDurableReservation, UsfError>;

    /// Vincula uma `ArkheCapability` a um verificador de W3C Bitstring Status List v1.0
    /// para validação atômica *fail-closed* (`REVOKED_AT_USE`) na transição `AUTHORIZED → INTENT_DURABLE`
    /// (`ADV-SA-04` / `P4-R2`).
    fn bind_bitstring_status_revocation(
        &self,
        _capability_id: &str,
        _binding: BitstringStatusBinding,
        _verifier: Arc<dyn W3cBitstringRevocationVerifier>,
    ) -> Result<(), UsfError> {
        Err(UsfError::PolicyDenied {
            detail: format!(
                "verificação atômica W3C Bitstring Status List ({ADV_SA_04_CONTROL_ID}) não implementada neste receptor"
            ),
        })
    }
}

/// Calcula `arguments_digest` (`sha256:<64 hex>`) sobre JCS/RFC 8785 com separador de
/// domínio `AOS-AUTH-001:ARGS:v1` (`AUTH-G0-01`).
pub fn compute_arguments_digest(arguments: &serde_json::Value) -> Result<String, UsfError> {
    let canonical = canonicalize_struct(arguments)?;
    let material = format!("{AOS_AUTH_001_ARGS_DOMAIN}:{canonical}");
    Ok(sha256_digest(material.as_bytes()))
}

#[derive(Serialize)]
struct UnsignedCapabilityPayload<'a> {
    capability_id: &'a str,
    issuer_id: &'a str,
    subject_id: &'a str,
    target_resource: &'a str,
    allowed_actions: &'a [String],
    max_uses: u64,
    revocation_epoch: u64,
    monotonic_deadline_ns: u64,
    wall_clock_expires_at: &'a str,
    max_wall_clock_skew_ns: u64,
    parent_capability_id: &'a Option<String>,
    delegation_depth: u32,
    max_delegation_depth: u32,
}

/// Calcula `capability_digest` (`sha256:<64 hex>`) canônico sobre os campos normativos
/// de `ArkheCapability` (`AUTH-G0-02`, `AUTH-G0-03`).
pub fn compute_capability_digest(capability: &ArkheCapability) -> Result<String, UsfError> {
    let payload = UnsignedCapabilityPayload {
        capability_id: &capability.capability_id,
        issuer_id: &capability.issuer_id,
        subject_id: &capability.subject_id,
        target_resource: &capability.target_resource,
        allowed_actions: &capability.allowed_actions,
        max_uses: capability.max_uses,
        revocation_epoch: capability.revocation_epoch,
        monotonic_deadline_ns: capability.monotonic_deadline_ns,
        wall_clock_expires_at: &capability.wall_clock_expires_at,
        max_wall_clock_skew_ns: capability.max_wall_clock_skew_ns,
        parent_capability_id: &capability.parent_capability_id,
        delegation_depth: capability.delegation_depth,
        max_delegation_depth: capability.max_delegation_depth,
    };
    let canonical = canonicalize_struct(&payload)?;
    let material = format!("AOS-AUTH-001:CAPABILITY:v1:{canonical}");
    Ok(sha256_digest(material.as_bytes()))
}

/// Calcula o digest encadeado da delegação (`AUTH-G0-03`).
pub fn compute_delegation_chain_digest(
    parent_chain_digest: Option<&str>,
    capability_digest: &str,
) -> String {
    let parent = parent_chain_digest.unwrap_or("ROOT");
    let material = format!("{AOS_AUTH_001_DELEGATION_DOMAIN}:{parent}:{capability_digest}");
    sha256_digest(material.as_bytes())
}

#[derive(Serialize)]
struct ApprovalSigningTuple<'a> {
    request_id: &'a str,
    arguments_digest: &'a str,
    target_resource: &'a str,
    action: &'a str,
    monotonic_deadline_ns: u64,
    approver_id: &'a str,
}

/// Assina uma `ApprovalReference` em Ed25519 vinculando a tupla
/// `(request_id, arguments_digest, target_resource, action, monotonic_deadline_ns, approver_id)`
/// (`AUTH-G0-04`).
#[allow(clippy::too_many_arguments)]
pub fn sign_approval_reference(
    request_id: impl Into<String>,
    arguments_digest: impl Into<String>,
    target_resource: impl Into<String>,
    action: impl Into<String>,
    monotonic_deadline_ns: u64,
    approver_id: impl Into<String>,
    key_id: impl Into<String>,
    signing_key: &SigningKey,
) -> Result<ApprovalReference, UsfError> {
    let request_id = request_id.into();
    let arguments_digest = arguments_digest.into();
    let target_resource = target_resource.into();
    let action = action.into();
    let approver_id = approver_id.into();
    let key_id = key_id.into();

    let tuple = ApprovalSigningTuple {
        request_id: &request_id,
        arguments_digest: &arguments_digest,
        target_resource: &target_resource,
        action: &action,
        monotonic_deadline_ns,
        approver_id: &approver_id,
    };
    let canonical = canonicalize_struct(&tuple)?;
    let material = format!("{AOS_AUTH_001_APPROVAL_DOMAIN}:{canonical}");
    let sig = signing_key.sign(material.as_bytes());

    Ok(ApprovalReference {
        request_id,
        arguments_digest,
        target_resource,
        action,
        monotonic_deadline_ns,
        approver_id,
        signature: DecisionSignature {
            algorithm: "Ed25519".to_string(),
            key_id,
            signature: hex::encode(sig.to_bytes()),
        },
    })
}

#[derive(Serialize)]
struct UnsignedAuthDecision<'a> {
    contract_version: &'a str,
    decision_id: &'a str,
    request_id: &'a str,
    verdict: AosAuthVerdict,
    capability_id: &'a str,
    capability_digest: &'a str,
    revocation_epoch: u64,
    nonce: &'a str,
    target_resource: &'a str,
    action: &'a str,
    canonicalization_profile: &'a str,
    arguments_digest: &'a str,
    process_start_identity: &'a ProcessStartIdentity,
    monotonic_deadline_ns: u64,
    wall_clock_expires_at: &'a str,
    max_wall_clock_skew_ns: u64,
    requires_human_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_reference: &'a Option<ApprovalReference>,
}

impl ProcessStartIdentity {
    /// Valida *fail-closed* todos os campos de `ProcessStartIdentity` (`AUTH-G0-02`).
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.pid == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "ProcessStartIdentity.pid deve ser >= 1 (AUTH-G0-02)".to_string(),
            });
        }
        if self.start_time_ns == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "ProcessStartIdentity.start_time_ns deve ser >= 1 (AUTH-G0-02)".to_string(),
            });
        }
        if self.boot_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "ProcessStartIdentity.boot_id é obrigatório (AUTH-G0-02)".to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.binary_hash) {
            return Err(UsfError::SchemaValidation {
                detail: "ProcessStartIdentity.binary_hash deve seguir sha256:<64 hex> (AUTH-G0-02)"
                    .to_string(),
            });
        }
        Ok(())
    }
}

impl ArkheCapability {
    /// Valida *fail-closed* os invariantes de `ArkheCapability` (`AUTH-G0-02..04`).
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.capability_id.trim().is_empty()
            || self.issuer_id.trim().is_empty()
            || self.subject_id.trim().is_empty()
            || self.target_resource.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "ArkheCapability exige capability_id, issuer_id, subject_id e target_resource preenchidos"
                    .to_string(),
            });
        }
        if self.allowed_actions.is_empty()
            || self.allowed_actions.iter().any(|a| a.trim().is_empty())
        {
            return Err(UsfError::SchemaValidation {
                detail: "ArkheCapability.allowed_actions deve conter ao menos uma ação não vazia"
                    .to_string(),
            });
        }
        if self.max_uses == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "ArkheCapability.max_uses deve ser >= 1 (AUTH-G0-03)".to_string(),
            });
        }
        if self.monotonic_deadline_ns == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "ArkheCapability.monotonic_deadline_ns deve ser >= 1 (AUTH-G0-04)"
                    .to_string(),
            });
        }
        parse_utc_timestamp(&self.wall_clock_expires_at).map_err(|_| {
            UsfError::SchemaValidation {
                detail: format!(
                    "ArkheCapability.wall_clock_expires_at '{}' inválido (esperado RFC 3339 UTC)",
                    self.wall_clock_expires_at
                ),
            }
        })?;
        if self.delegation_depth > self.max_delegation_depth {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ArkheCapability '{}' excede max_delegation_depth ({} > {}) (AUTH-G0-03)",
                    self.capability_id, self.delegation_depth, self.max_delegation_depth
                ),
            });
        }
        match (&self.parent_capability_id, self.delegation_depth) {
            (None, 0) => {}
            (Some(parent), depth) if depth > 0 && !parent.trim().is_empty() => {}
            _ => {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "ArkheCapability '{}' possui parent_capability_id incompatível com delegation_depth={} (AUTH-G0-03)",
                        self.capability_id, self.delegation_depth
                    ),
                });
            }
        }
        let expected_digest = compute_capability_digest(self)?;
        if self.capability_digest != expected_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ArkheCapability '{}' possui capability_digest divergente do corpo canônico",
                    self.capability_id
                ),
            });
        }
        if !is_valid_sha256_digest(&self.delegation_chain_digest) {
            return Err(UsfError::SchemaValidation {
                detail: "ArkheCapability.delegation_chain_digest deve seguir sha256:<64 hex>"
                    .to_string(),
            });
        }
        Ok(())
    }
}

fn verify_ed25519_sig(
    sig: &DecisionSignature,
    payload: &[u8],
    verifying_keys: &BTreeMap<String, VerifyingKey>,
    context: &str,
) -> Result<(), UsfError> {
    if sig.algorithm != "Ed25519" {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{context}: algoritmo '{}' rejeitado (esperado Ed25519)",
                sig.algorithm
            ),
        });
    }
    if sig.key_id.trim().is_empty() {
        return Err(UsfError::PolicyDenied {
            detail: format!("{context}: key_id ausente na assinatura Ed25519"),
        });
    }
    let Some(vk) = verifying_keys.get(&sig.key_id) else {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{context}: key_id '{}' desconhecido ou revogado",
                sig.key_id
            ),
        });
    };
    let raw_sig = hex::decode(&sig.signature).map_err(|_| UsfError::PolicyDenied {
        detail: format!("{context}: assinatura Ed25519 não é hexadecimal válido"),
    })?;
    let sig_bytes: [u8; 64] = raw_sig.try_into().map_err(|_| UsfError::PolicyDenied {
        detail: format!("{context}: assinatura Ed25519 deve possuir exatamente 64 bytes"),
    })?;
    let signature = Signature::from_bytes(&sig_bytes);
    vk.verify(payload, &signature)
        .map_err(|_| UsfError::PolicyDenied {
            detail: format!(
                "{context}: assinatura Ed25519 inválida para key_id '{}'",
                sig.key_id
            ),
        })
}

fn verify_decision_signature(
    decision: &AosAuthDecision,
    verifying_keys: &BTreeMap<String, VerifyingKey>,
) -> Result<(), UsfError> {
    let unsigned = UnsignedAuthDecision {
        contract_version: &decision.contract_version,
        decision_id: &decision.decision_id,
        request_id: &decision.request_id,
        verdict: decision.verdict,
        capability_id: &decision.capability_id,
        capability_digest: &decision.capability_digest,
        revocation_epoch: decision.revocation_epoch,
        nonce: &decision.nonce,
        target_resource: &decision.target_resource,
        action: &decision.action,
        canonicalization_profile: &decision.canonicalization_profile,
        arguments_digest: &decision.arguments_digest,
        process_start_identity: &decision.process_start_identity,
        monotonic_deadline_ns: decision.monotonic_deadline_ns,
        wall_clock_expires_at: &decision.wall_clock_expires_at,
        max_wall_clock_skew_ns: decision.max_wall_clock_skew_ns,
        requires_human_approval: decision.requires_human_approval,
        approval_reference: &decision.approval_reference,
    };
    let canonical = canonicalize_struct(&unsigned)?;
    let material = format!("{AOS_AUTH_001_DECISION_DOMAIN}:{canonical}");
    verify_ed25519_sig(
        &decision.decision_signature,
        material.as_bytes(),
        verifying_keys,
        "AOS-AUTH-001/AuthorizationDecision",
    )
}

fn verify_approval_signature(
    approval: &ApprovalReference,
    approver_keys: &BTreeMap<String, VerifyingKey>,
) -> Result<(), UsfError> {
    if approval.request_id.trim().is_empty()
        || approval.target_resource.trim().is_empty()
        || approval.action.trim().is_empty()
        || approval.approver_id.trim().is_empty()
        || approval.monotonic_deadline_ns == 0
        || !is_valid_sha256_digest(&approval.arguments_digest)
    {
        return Err(UsfError::SchemaValidation {
            detail:
                "ApprovalReference contém campos obrigatórios ausentes ou inválidos (AUTH-G0-04)"
                    .to_string(),
        });
    }
    let tuple = ApprovalSigningTuple {
        request_id: &approval.request_id,
        arguments_digest: &approval.arguments_digest,
        target_resource: &approval.target_resource,
        action: &approval.action,
        monotonic_deadline_ns: approval.monotonic_deadline_ns,
        approver_id: &approval.approver_id,
    };
    let canonical = canonicalize_struct(&tuple)?;
    let material = format!("{AOS_AUTH_001_APPROVAL_DOMAIN}:{canonical}");
    verify_ed25519_sig(
        &approval.signature,
        material.as_bytes(),
        approver_keys,
        "AOS-AUTH-001/ApprovalReference",
    )
}

fn derive_broker_signing_key(broker_id: &str, key_seed: &str) -> (String, SigningKey) {
    let seed_hex =
        sha256_bytes_hex(format!("AOS-AUTH-001:BROKER-KEY:v1:{broker_id}:{key_seed}").as_bytes());
    let seed_bytes = hex::decode(&seed_hex).expect("sha256_bytes_hex sempre produz 64 hex");
    let seed_array: [u8; 32] = seed_bytes
        .try_into()
        .expect("sha256_bytes_hex sempre produz 32 bytes");
    let signing_key = SigningKey::from_bytes(&seed_array);
    let pk_digest = sha256_bytes_hex(&signing_key.verifying_key().to_bytes());
    let key_id = format!("aos-ed25519-{}", &pk_digest[..16]);
    (key_id, signing_key)
}

/// Resultado de execução devolvido pelo `ExecutionBroker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub execution_id: String,
    pub output_digest: String,
    pub output_bytes: Vec<u8>,
    pub replayed_from_idempotency: bool,
}

/// Relógio monotônico injetável utilizado pelo `ExecutionBroker` para enforçar
/// `ec.timeout_ms`, `monotonic_deadline_ns` e deriva física HLC (`max_physical_drift_ms`)
/// de modo determinístico e *fail-closed*.
pub trait ExecutionClock: fmt::Debug + Send + Sync {
    /// Retorna o instante atual em milissegundos em uma escala monotônica.
    fn now_ms(&self) -> u64;

    /// Retorna o instante atual em nanossegundos em uma escala monotônica.
    fn now_ns(&self) -> u64 {
        self.now_ms().saturating_mul(1_000_000)
    }

    /// Retorna o instante físico observado em milissegundos para validação de
    /// deriva física HLC (`max_physical_drift_ms`) em `CausalProofHlcV01`.
    fn physical_time_ms(&self) -> u64 {
        self.now_ms()
    }
}

/// Relógio monotônico padrão baseado em `std::time::Instant`.
#[derive(Debug)]
pub struct MonotonicSystemClock {
    origin: Instant,
}

impl MonotonicSystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for MonotonicSystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionClock for MonotonicSystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn physical_time_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or_else(|_| self.now_ms())
    }
}

/// Relógio determinístico controlável em testes e simulações para validar
/// enforcement *fail-closed* de `ec.timeout_ms` e deriva física HLC sem depender de `sleep`.
#[derive(Debug, Clone)]
pub struct DeterministicClock {
    now_ms: Arc<AtomicU64>,
    physical_ms: Arc<AtomicU64>,
    has_explicit_physical_ms: Arc<AtomicBool>,
}

impl DeterministicClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_ms)),
            physical_ms: Arc::new(AtomicU64::new(initial_ms)),
            has_explicit_physical_ms: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_physical_ms(initial_monotonic_ms: u64, initial_physical_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_monotonic_ms)),
            physical_ms: Arc::new(AtomicU64::new(initial_physical_ms)),
            has_explicit_physical_ms: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        let next = self
            .now_ms
            .fetch_add(delta_ms, Ordering::SeqCst)
            .saturating_add(delta_ms);
        if self.has_explicit_physical_ms.load(Ordering::SeqCst) {
            self.physical_ms.fetch_add(delta_ms, Ordering::SeqCst);
        }
        next
    }

    pub fn set_ms(&self, value_ms: u64) {
        self.now_ms.store(value_ms, Ordering::SeqCst);
    }

    pub fn set_physical_ms(&self, value_ms: u64) {
        self.physical_ms.store(value_ms, Ordering::SeqCst);
        self.has_explicit_physical_ms.store(true, Ordering::SeqCst);
    }
}

impl ExecutionClock for DeterministicClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn physical_time_ms(&self) -> u64 {
        if self.has_explicit_physical_ms.load(Ordering::SeqCst) {
            self.physical_ms.load(Ordering::SeqCst)
        } else {
            self.now_ms()
        }
    }
}

#[derive(Debug)]
struct AosAuthRuntimeState {
    revocation_epoch: u64,
    leases: BTreeMap<String, CapabilityLease>,
    bitstring_revocation_bindings: BTreeMap<
        String,
        (
            BitstringStatusBinding,
            Arc<dyn W3cBitstringRevocationVerifier>,
        ),
    >,
    used_nonces: BTreeSet<String>,
    intent_ledger: Vec<IntentDurableReservation>,
    hlc_watermarks: BTreeMap<(String, String), (u64, u64)>,
    intent_k_idem_registry: BTreeMap<String, String>,
    fencing_generation_by_resource: BTreeMap<String, u64>,
}

/// Verifica atomicamente a W3C Bitstring Status List para a capacidade e toda a sua
/// cadeia de delegação (até a raiz) sob o lock `auth_state`, rejeitando *fail-closed*
/// com `REVOKED_AT_USE` e avançando `minimum_sequence` monotonicamente (`ADV-SA-04`).
fn verify_capability_chain_bitstring_revocation(
    state: &mut AosAuthRuntimeState,
    capability_id: &str,
) -> Result<(), UsfError> {
    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cursor = Some(capability_id.to_string());
    while let Some(current_id) = cursor {
        if !visited.insert(current_id.clone()) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ciclo detectado na cadeia de delegação de '{capability_id}' ({ADV_SA_04_CONTROL_ID})"
                ),
            });
        }
        let parent_id = state
            .leases
            .get(&current_id)
            .and_then(|lease| lease.capability.parent_capability_id.clone());
        chain.push(current_id);
        cursor = parent_id;
    }

    for cap_id in chain {
        if let Some((binding, verifier)) = state.bitstring_revocation_bindings.get_mut(&cap_id) {
            let result = verifier.verify_not_revoked_at_use(capability_id, binding)?;
            if result.revoked {
                return Err(UsfError::RevokedAtUse {
                    capability_id: capability_id.to_string(),
                    status_list_id: result.status_list_id,
                    bit_index: result.status_list_index,
                    sequence: result.observed_sequence,
                    detail: format!("verificador sinalizou bit revogado ({ADV_SA_04_CONTROL_ID})"),
                });
            }
            if result.observed_sequence > binding.minimum_sequence {
                binding.minimum_sequence = result.observed_sequence;
            }
        }
    }
    Ok(())
}

/// Único ponto autorizado a emitir `EC` autenticado e iniciar execuções (`USF-I04`, `AOS-AUTH-001`).
///
/// Substitui o ledger apenas em memória por `EffectLedgerPort` durável (`AOS-EFFECT-001`)
/// apoiado no WAL SQLite de `arkhe-os-wormgraph` (`ATK-M07`), com separação criptográfica
/// `ATK-M06` (executor) vs `ATK-M08` (verificador independente).
pub struct ExecutionBroker {
    broker_id: String,
    signing_key: SigningKey,
    key_id: String,
    verifying_keys: BTreeMap<String, VerifyingKey>,
    approver_keys: BTreeMap<String, VerifyingKey>,
    counter: u64,
    attempt_counter: u64,
    effect_ledger: Arc<dyn EffectLedgerPort>,
    verifier_identity: String,
    verifier_signing_key: SigningKey,
    last_sequence_by_stream: BTreeMap<String, u64>,
    clock: Arc<dyn ExecutionClock>,
    _owned_ledger_dir: Option<TempDir>,
    auth_state: Arc<Mutex<AosAuthRuntimeState>>,
}

impl fmt::Debug for ExecutionBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionBroker")
            .field("broker_id", &self.broker_id)
            .field("key_id", &self.key_id)
            .field("counter", &self.counter)
            .field("attempt_counter", &self.attempt_counter)
            .field("verifier_identity", &self.verifier_identity)
            .field("registered_verifying_keys", &self.verifying_keys.len())
            .field("registered_approver_keys", &self.approver_keys.len())
            .field("clock", &self.clock)
            .finish()
    }
}

impl ExecutionBroker {
    /// Constrói um `ExecutionBroker` derivando deterministicamente um par de chaves Ed25519
    /// com `key_id` explícito a partir de `(broker_id, key_seed)` (substituindo o antigo
    /// esquema simétrico sem `key_id`/`revocation_epoch`).
    pub fn new(broker_id: impl Into<String>, key_seed: impl Into<String>) -> Self {
        Self::with_clock(broker_id, key_seed, Arc::new(MonotonicSystemClock::new()))
    }

    /// Constrói um `ExecutionBroker` com relógio explícito (ex.: `DeterministicClock`)
    /// apoiado em um `WormgraphEffectLedger` durável em disco (SQLite WAL `synchronous=FULL`).
    pub fn with_clock(
        broker_id: impl Into<String>,
        key_seed: impl Into<String>,
        clock: Arc<dyn ExecutionClock>,
    ) -> Self {
        let broker_id = broker_id.into();
        let key_seed = key_seed.into();
        let (key_id, signing_key) = derive_broker_signing_key(&broker_id, &key_seed);
        Self::with_signing_key(broker_id, key_id, signing_key, 0, clock)
    }

    /// Constrói um `ExecutionBroker` conectado a um `EffectLedgerPort` durável explícito.
    pub fn with_effect_ledger(
        broker_id: impl Into<String>,
        key_seed: impl Into<String>,
        effect_ledger: Arc<dyn EffectLedgerPort>,
    ) -> Self {
        Self::with_clock_and_effect_ledger(
            broker_id,
            key_seed,
            Arc::new(MonotonicSystemClock::new()),
            effect_ledger,
        )
    }

    /// Constrói um `ExecutionBroker` com relógio e `EffectLedgerPort` explícitos.
    pub fn with_clock_and_effect_ledger(
        broker_id: impl Into<String>,
        key_seed: impl Into<String>,
        clock: Arc<dyn ExecutionClock>,
        effect_ledger: Arc<dyn EffectLedgerPort>,
    ) -> Self {
        let broker_id = broker_id.into();
        let key_seed = key_seed.into();
        let (key_id, signing_key) = derive_broker_signing_key(&broker_id, &key_seed);
        Self::with_signing_key_and_effect_ledger(
            broker_id,
            key_id,
            signing_key,
            0,
            clock,
            effect_ledger,
        )
    }

    /// Constrói um `ExecutionBroker` com chave Ed25519 explícita, `key_id` e
    /// `revocation_epoch` inicial (`AOS-AUTH-001`), apoiado em `WormgraphEffectLedger` durável.
    pub fn with_signing_key(
        broker_id: impl Into<String>,
        key_id: impl Into<String>,
        signing_key: SigningKey,
        initial_revocation_epoch: u64,
        clock: Arc<dyn ExecutionClock>,
    ) -> Self {
        let owned_dir =
            TempDir::new().expect("falha ao criar diretório temporário para WormgraphEffectLedger");
        let ledger = WormgraphEffectLedger::open(WalConfig::new(owned_dir.path()))
            .expect("falha ao abrir WormgraphEffectLedger durável");
        let mut broker = Self::with_signing_key_and_effect_ledger(
            broker_id,
            key_id,
            signing_key,
            initial_revocation_epoch,
            clock,
            Arc::new(ledger),
        );
        broker._owned_ledger_dir = Some(owned_dir);
        broker
    }

    /// Constrói um `ExecutionBroker` com chave Ed25519 explícita, `key_id`,
    /// `revocation_epoch` inicial e `EffectLedgerPort` durável explícito.
    pub fn with_signing_key_and_effect_ledger(
        broker_id: impl Into<String>,
        key_id: impl Into<String>,
        signing_key: SigningKey,
        initial_revocation_epoch: u64,
        clock: Arc<dyn ExecutionClock>,
        effect_ledger: Arc<dyn EffectLedgerPort>,
    ) -> Self {
        let broker_id = broker_id.into();
        let key_id = key_id.into();
        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(key_id.clone(), signing_key.verifying_key());
        let verifier_identity = format!("atk-m08:verifier:{broker_id}");
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE/ATK-M08/VERIFIER-KEY/v1:");
        hasher.update(broker_id.as_bytes());
        hasher.update(b":");
        hasher.update(&signing_key.to_bytes());
        let verifier_seed = *hasher.finalize().as_bytes();
        let verifier_signing_key = SigningKey::from_bytes(&verifier_seed);
        Self {
            broker_id,
            signing_key,
            key_id,
            verifying_keys,
            approver_keys: BTreeMap::new(),
            counter: 0,
            attempt_counter: 0,
            effect_ledger,
            verifier_identity,
            verifier_signing_key,
            last_sequence_by_stream: BTreeMap::new(),
            clock,
            _owned_ledger_dir: None,
            auth_state: Arc::new(Mutex::new(AosAuthRuntimeState {
                revocation_epoch: initial_revocation_epoch,
                leases: BTreeMap::new(),
                bitstring_revocation_bindings: BTreeMap::new(),
                used_nonces: BTreeSet::new(),
                intent_ledger: Vec::new(),
                hlc_watermarks: BTreeMap::new(),
                intent_k_idem_registry: BTreeMap::new(),
                fencing_generation_by_resource: BTreeMap::new(),
            })),
        }
    }

    /// Retorna a porta de ledger durável `AOS-EFFECT-001` utilizada por este broker.
    pub fn effect_ledger(&self) -> &Arc<dyn EffectLedgerPort> {
        &self.effect_ledger
    }

    /// Identidade canônica de executor (`ATK-M06`), distinta de `verifier_identity` (`ATK-M08`).
    pub fn executor_identity(&self) -> String {
        format!("atk-m06:broker:{}", self.broker_id)
    }

    /// Identidade canônica do verificador independente (`ATK-M08`).
    pub fn verifier_identity(&self) -> &str {
        &self.verifier_identity
    }

    /// Substitui o relógio utilizado para medir `ec.timeout_ms` e `monotonic_deadline_ns`.
    pub fn set_clock(&mut self, clock: Arc<dyn ExecutionClock>) {
        self.clock = clock;
    }

    pub fn broker_id(&self) -> &str {
        &self.broker_id
    }

    /// Identificador da chave Ed25519 ativa deste broker (`AOS-AUTH-001`).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Chave pública Ed25519 ativa deste broker (`AOS-AUTH-001`).
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Registra uma chave pública Ed25519 autorizada para assinaturas de aprovação humana (`AUTH-G0-04`).
    pub fn register_approver_key(
        &mut self,
        key_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) {
        self.approver_keys.insert(key_id.into(), verifying_key);
    }

    /// Retorna a época de revogação monotônica atual (`AUTH-G0-02`).
    pub fn current_revocation_epoch(&self) -> Result<u64, UsfError> {
        let state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        Ok(state.revocation_epoch)
    }

    /// Avança monotonicamente a época de revogação (`AUTH-G0-02`), invalidando
    /// decisões, capacidades e contratos emitidos em épocas anteriores.
    pub fn advance_revocation_epoch(&self, new_epoch: u64) -> Result<u64, UsfError> {
        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        if new_epoch < state.revocation_epoch {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "rollback de revocation_epoch rejeitado fail-closed ({new_epoch} < {}) (AUTH-G0-02)",
                    state.revocation_epoch
                ),
            });
        }
        state.revocation_epoch = new_epoch;
        Ok(state.revocation_epoch)
    }

    /// Registra uma `ArkheCapability` validando cadeia de delegação, profundidade máxima
    /// e época de revogação (`AUTH-G0-02`, `AUTH-G0-03`).
    pub fn register_capability(
        &self,
        capability: ArkheCapability,
    ) -> Result<CapabilityLease, UsfError> {
        capability.validate()?;
        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        if capability.revocation_epoch < state.revocation_epoch {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ArkheCapability '{}' emitida em revocation_epoch defasado ({} < {}) (AUTH-G0-02)",
                    capability.capability_id, capability.revocation_epoch, state.revocation_epoch
                ),
            });
        }
        if let Some(ref parent_id) = capability.parent_capability_id {
            let Some(parent_lease) = state.leases.get(parent_id) else {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "ArkheCapability '{}' referencia parent_capability_id '{}' inexistente (AUTH-G0-03)",
                        capability.capability_id, parent_id
                    ),
                });
            };
            let parent = &parent_lease.capability;
            if capability.delegation_depth != parent.delegation_depth.saturating_add(1) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "ArkheCapability '{}' possui delegation_depth={} incompatível com pai '{}' (depth={}) (AUTH-G0-03)",
                        capability.capability_id,
                        capability.delegation_depth,
                        parent_id,
                        parent.delegation_depth
                    ),
                });
            }
            if capability.max_delegation_depth > parent.max_delegation_depth {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "delegação '{}' tentou ampliar max_delegation_depth ({} > {}) (AUTH-G0-03)",
                        capability.capability_id,
                        capability.max_delegation_depth,
                        parent.max_delegation_depth
                    ),
                });
            }
            if capability.max_uses > parent.max_uses {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "delegação '{}' tentou ampliar max_uses ({} > {}) (AUTH-G0-03)",
                        capability.capability_id, capability.max_uses, parent.max_uses
                    ),
                });
            }
            if capability.monotonic_deadline_ns > parent.monotonic_deadline_ns {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "delegação '{}' tentou ampliar monotonic_deadline_ns ({} > {}) (AUTH-G0-03)",
                        capability.capability_id,
                        capability.monotonic_deadline_ns,
                        parent.monotonic_deadline_ns
                    ),
                });
            }
            let expected_chain = compute_delegation_chain_digest(
                Some(&parent.delegation_chain_digest),
                &capability.capability_digest,
            );
            if capability.delegation_chain_digest != expected_chain {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "ArkheCapability '{}' possui delegation_chain_digest divergente da cadeia do pai '{}' (AUTH-G0-03)",
                        capability.capability_id, parent_id
                    ),
                });
            }
        } else {
            let expected_chain =
                compute_delegation_chain_digest(None, &capability.capability_digest);
            if capability.delegation_chain_digest != expected_chain {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "ArkheCapability raiz '{}' possui delegation_chain_digest inválido (AUTH-G0-03)",
                        capability.capability_id
                    ),
                });
            }
        }

        let lease = CapabilityLease {
            capability: capability.clone(),
            consumed_uses: 0,
        };
        state
            .leases
            .insert(capability.capability_id.clone(), lease.clone());
        Ok(lease)
    }

    /// Vincula uma `ArkheCapability` já registrada a uma W3C Bitstring Status List v1.0
    /// para verificação atômica *fail-closed* (`REVOKED_AT_USE`) na linearização
    /// `AUTHORIZED → INTENT_DURABLE` (`ADV-SA-04` / `P4-R2`).
    pub fn bind_bitstring_status_revocation(
        &self,
        capability_id: &str,
        binding: BitstringStatusBinding,
        verifier: Arc<dyn W3cBitstringRevocationVerifier>,
    ) -> Result<(), UsfError> {
        <Self as AosAuthContract>::bind_bitstring_status_revocation(
            self,
            capability_id,
            binding,
            verifier,
        )
    }

    /// Emite uma `AosAuthDecision` assinada em Ed25519 vinculando `arguments_digest`,
    /// `capability_digest`, `revocation_epoch`, `nonce`, `process_start_identity`,
    /// `monotonic_deadline_ns` e `approval_reference` (`AUTH-G0-01..04`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_auth_decision(
        &self,
        capability_id: &str,
        decision_id: impl Into<String>,
        request_id: impl Into<String>,
        action: impl Into<String>,
        arguments: &serde_json::Value,
        nonce: impl Into<String>,
        process_start_identity: ProcessStartIdentity,
        requires_human_approval: bool,
        approval_reference: Option<ApprovalReference>,
    ) -> Result<AosAuthDecision, UsfError> {
        process_start_identity.validate()?;
        let action = action.into();
        let nonce = nonce.into();
        let decision_id = decision_id.into();
        let request_id = request_id.into();

        if nonce.len() < 16 || nonce.len() > 128 {
            return Err(UsfError::SchemaValidation {
                detail: "AosAuthDecision.nonce deve possuir entre 16 e 128 caracteres (AUTH-G0-02)"
                    .to_string(),
            });
        }

        let arguments_digest = compute_arguments_digest(arguments)?;
        let (capability, current_epoch) = {
            let mut state = self
                .auth_state
                .lock()
                .map_err(|_| UsfError::ExecutionFailed {
                    detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)"
                        .to_string(),
                })?;
            let Some(lease_cap) = state
                .leases
                .get(capability_id)
                .map(|l| l.capability.clone())
            else {
                return Err(UsfError::PolicyDenied {
                    detail: format!("ArkheCapability '{capability_id}' não registrada no broker"),
                });
            };
            verify_capability_chain_bitstring_revocation(&mut state, capability_id)?;
            (lease_cap, state.revocation_epoch)
        };

        if capability.revocation_epoch < current_epoch {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ArkheCapability '{}' revogada (epoch {} < {}) (AUTH-G0-02)",
                    capability.capability_id, capability.revocation_epoch, current_epoch
                ),
            });
        }
        if !capability.allowed_actions.iter().any(|a| a == &action) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ação '{}' não autorizada pela capacidade '{}'",
                    action, capability.capability_id
                ),
            });
        }

        let unsigned = UnsignedAuthDecision {
            contract_version: AOS_AUTH_001_VERSION,
            decision_id: &decision_id,
            request_id: &request_id,
            verdict: AosAuthVerdict::Allow,
            capability_id: &capability.capability_id,
            capability_digest: &capability.capability_digest,
            revocation_epoch: current_epoch,
            nonce: &nonce,
            target_resource: &capability.target_resource,
            action: &action,
            canonicalization_profile: AOS_AUTH_001_CANONICALIZATION_PROFILE,
            arguments_digest: &arguments_digest,
            process_start_identity: &process_start_identity,
            monotonic_deadline_ns: capability.monotonic_deadline_ns,
            wall_clock_expires_at: &capability.wall_clock_expires_at,
            max_wall_clock_skew_ns: capability.max_wall_clock_skew_ns,
            requires_human_approval,
            approval_reference: &approval_reference,
        };
        let canonical = canonicalize_struct(&unsigned)?;
        let material = format!("{AOS_AUTH_001_DECISION_DOMAIN}:{canonical}");
        let sig = self.signing_key.sign(material.as_bytes());

        Ok(AosAuthDecision {
            contract_version: AOS_AUTH_001_VERSION.to_string(),
            decision_id,
            request_id,
            verdict: AosAuthVerdict::Allow,
            capability_id: capability.capability_id,
            capability_digest: capability.capability_digest,
            revocation_epoch: current_epoch,
            nonce,
            target_resource: capability.target_resource,
            action,
            canonicalization_profile: AOS_AUTH_001_CANONICALIZATION_PROFILE.to_string(),
            arguments_digest,
            process_start_identity,
            monotonic_deadline_ns: capability.monotonic_deadline_ns,
            wall_clock_expires_at: capability.wall_clock_expires_at,
            max_wall_clock_skew_ns: capability.max_wall_clock_skew_ns,
            requires_human_approval,
            approval_reference,
            decision_signature: DecisionSignature {
                algorithm: "Ed25519".to_string(),
                key_id: self.key_id.clone(),
                signature: hex::encode(sig.to_bytes()),
            },
        })
    }

    /// Snapshot imutável das reservas `AUTHORIZED → INTENT_DURABLE` gravadas no ledger.
    pub fn intent_ledger_snapshot(&self) -> Result<Vec<IntentDurableReservation>, UsfError> {
        let state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        Ok(state.intent_ledger.clone())
    }

    /// Consulta o estado atual de um `CapabilityLease` registrado no broker.
    pub fn capability_lease(
        &self,
        capability_id: &str,
    ) -> Result<Option<CapabilityLease>, UsfError> {
        let state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        Ok(state.leases.get(capability_id).cloned())
    }

    /// Retorna o piso atual de *generation fencing* (P6) para `target_resource`.
    pub fn current_fencing_generation(&self, target_resource: &str) -> Result<u64, UsfError> {
        let state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        Ok(state
            .fencing_generation_by_resource
            .get(target_resource)
            .copied()
            .unwrap_or(1))
    }

    /// Avança monotonicamente a época de *generation fencing* (P6) para `target_resource`,
    /// invalidando intenções `AosIntentV04` de gerações obsoletas (*fail-closed*).
    pub fn advance_fencing_generation(
        &self,
        target_resource: &str,
        new_generation: u64,
    ) -> Result<u64, UsfError> {
        if target_resource.trim().is_empty() || new_generation == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "target_resource não vazio e new_generation >= 1 são obrigatórios para generation fencing (P6)"
                    .to_string(),
            });
        }
        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        let current = state
            .fencing_generation_by_resource
            .get(target_resource)
            .copied()
            .unwrap_or(1);
        if new_generation < current {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "rollback de generation fencing rejeitado fail-closed para '{target_resource}' ({new_generation} < {current})"
                ),
            });
        }
        state
            .fencing_generation_by_resource
            .insert(target_resource.to_string(), new_generation);
        Ok(new_generation)
    }

    /// Retorna a última tupla HLC `(hlc_physical_ms, hlc_logical_counter)` aceita
    /// no domínio de consistência informado (P7-HLC).
    pub fn last_causal_hlc(
        &self,
        consistency_domain: &str,
    ) -> Result<Option<(u64, u64)>, UsfError> {
        let state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        Ok(state
            .hlc_watermarks
            .iter()
            .filter(|((dom, _), _)| dom == consistency_domain)
            .map(|(_, &hlc)| hlc)
            .max())
    }

    /// Ponto único de despacho *fail-closed* para efeitos externos acoplando a cadeia completa
    /// `P9 (HumanBoundary / ApprovalReference) → P8 (AosIdentityBindingRecord VERIFIED_IN_SCOPE)
    /// → P7-HLC (AosCausalityRecord) → P6 (AosIntentRecord com generation fencing)` diretamente
    /// via `AgiProtocolVerifier::verify_agi_protocol_envelope`, preservando `FREEZE = NOT_AUTHORIZED`,
    /// antes da reserva `AUTHORIZED → INTENT_DURABLE` e da invocação de `executor`.
    pub fn dispatch_external_effect_guarded<F>(
        &self,
        decision: &AosAuthDecision,
        dispatch: &AosDispatchRequest,
        observed_process: &ProcessStartIdentity,
        envelope: Option<&AgiProtocolDispatchEnvelope>,
        executor: F,
    ) -> Result<(IntentDurableReservation, ExecutionOutcome), UsfError>
    where
        F: FnOnce() -> Result<Vec<u8>, UsfError>,
    {
        let Some(envelope) = envelope else {
            return Err(UsfError::PolicyDenied {
                detail: "efeito externo rejeitado fail-closed: AgiProtocolDispatchEnvelope (P9->P8->P7-HLC->P6) ausente"
                    .to_string(),
            });
        };

        // P9 (HumanBoundary): exige aprovação humana explícita e assinatura Ed25519 válida.
        if !envelope.require_human_boundary || !decision.requires_human_approval {
            return Err(UsfError::PolicyDenied {
                detail: "efeito externo rejeitado fail-closed: fronteira P9 (HumanBoundary) é obrigatória"
                    .to_string(),
            });
        }
        let Some(ref approval) = dispatch.approval_reference else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "efeito externo rejeitado fail-closed: ApprovalReference (HumanBoundary/P9) ausente para request_id '{}'",
                    dispatch.request_id
                ),
            });
        };
        if let Some(ref decision_approval) = decision.approval_reference {
            if decision_approval != approval {
                return Err(UsfError::PolicyDenied {
                    detail: "ApprovalReference no despacho diverge da aprovação vinculada à AosAuthDecision (P9)"
                        .to_string(),
                });
            }
        }
        verify_approval_signature(approval, &self.approver_keys)?;
        let actual_arguments_digest = compute_arguments_digest(&dispatch.arguments)?;
        if approval.request_id != dispatch.request_id
            || approval.arguments_digest != actual_arguments_digest
            || approval.target_resource != dispatch.target_resource
            || approval.action != dispatch.action
            || approval.monotonic_deadline_ns != decision.monotonic_deadline_ns
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ApprovalReference (HumanBoundary/P9 / AUTH-G0-04) desvinculada da tupla de despacho (arguments_digest/request_id/target/action/deadline) para request_id '{}'",
                    dispatch.request_id
                ),
            });
        }

        // Alinhamento estrito entre AosIntentRecord e a solicitação de despacho autorizada.
        if envelope.intent.k_idem.target_resource_id != dispatch.target_resource
            || envelope.intent.k_idem.target_action_id != dispatch.action
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "AosIntentRecord '{}' diverge do alvo/ação autorizado (esperado '{}'/'{}', recebido '{}'/'{}')",
                    envelope.intent.intent_id,
                    dispatch.target_resource,
                    dispatch.action,
                    envelope.intent.k_idem.target_resource_id,
                    envelope.intent.k_idem.target_action_id,
                ),
            });
        }
        if envelope.intent.auth_decision_ref != decision.decision_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "AosIntentRecord '{}' possui auth_decision_ref '{}' divergente de decision_id '{}'",
                    envelope.intent.intent_id, envelope.intent.auth_decision_ref, decision.decision_id
                ),
            });
        }

        // Pré-validação somente leitura P8 -> P7-HLC -> P6 + FREEZE = NOT_AUTHORIZED
        // contra o relógio físico do broker antes de reservar intenção ou mutar watermarks.
        let observed_physical_ms = self.clock.physical_time_ms();
        self.validate_agi_protocol_envelope_readonly(
            &envelope.identity_binding,
            &envelope.causality,
            &envelope.intent,
            observed_physical_ms,
            &envelope.freeze_gate,
        )?;

        // Linearização atômica AUTHORIZED -> INTENT_DURABLE (AUTH-G0-01..04).
        let reservation = self.verify_and_reserve_intent(decision, dispatch, observed_process)?;

        // Commit atômico da cadeia canônica P8 -> P7-HLC -> P6 + FREEZE = NOT_AUTHORIZED via AgiProtocolVerifier.
        self.verify_agi_protocol_envelope(
            &envelope.identity_binding,
            &envelope.causality,
            &envelope.intent,
            observed_physical_ms,
            &envelope.freeze_gate,
        )?;

        let bytes = executor()?;
        let output_digest = sha256_digest(&bytes);
        let outcome = ExecutionOutcome {
            execution_id: format!(
                "{}:use-{}",
                reservation.decision_id, reservation.use_sequence_token
            ),
            output_digest,
            output_bytes: bytes,
            replayed_from_idempotency: false,
        };
        Ok((reservation, outcome))
    }

    /// Valida *fail-closed* um `ExecutionIsolationProfile` (`USF-EXEC-002` / `FS-I09`),
    /// exigindo `enforcement_result == CONFIRMED` (rejeitando `REJECTED` e `UNSUPPORTED`
    /// sem equivalência presumida).
    pub fn validate_isolation_profile(
        &self,
        profile: &ExecutionIsolationProfile,
    ) -> Result<(), UsfError> {
        profile.validate_confirmed()
    }

    /// Emite um `ExecutionContract` (`EC`) autenticado com perfil `FhsMountPolicy`
    /// padrão *fail-closed* para a `trust_zone`, após verificar `LC`, `PolicyDecision`,
    /// `fail_closed == true` e limites de `resource_budget`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_execution_contract(
        &mut self,
        ucc: &UniversalComponentContract,
        lifecycle: &LifecycleRecord,
        policy_engine: &PolicyEngine,
        policy_decision: &PolicyDecision,
        trust_zone: TrustZone,
        idempotency_key: impl Into<String>,
        resource_budget: ResourceBudget,
        timeout_ms: u64,
    ) -> Result<ExecutionContract, UsfError> {
        self.issue_execution_contract_with_fhs_policy(
            ucc,
            lifecycle,
            policy_engine,
            policy_decision,
            trust_zone,
            idempotency_key,
            resource_budget,
            FhsMountPolicy::strict_for_zone(trust_zone),
            timeout_ms,
        )
    }

    /// Emite um `ExecutionContract` (`EC`) autenticado exigindo `BaselinePass == true`
    /// verificado pelo `PolicyEngine` sempre que `fhs_mount_policy.boot == BootMountMode::RoDigestVerified`
    /// (`SEC-T-012` / `USF-SEC-I01`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_execution_contract_with_security_baseline(
        &mut self,
        ucc: &UniversalComponentContract,
        lifecycle: &LifecycleRecord,
        policy_engine: &PolicyEngine,
        policy_decision: &PolicyDecision,
        trust_zone: TrustZone,
        idempotency_key: impl Into<String>,
        resource_budget: ResourceBudget,
        fhs_mount_policy: FhsMountPolicy,
        baseline_verdict: Option<&SecurityBaselineVerdict>,
        timeout_ms: u64,
    ) -> Result<ExecutionContract, UsfError> {
        enforce_security_baseline_for_boot_policy(
            &fhs_mount_policy,
            policy_engine,
            baseline_verdict,
        )?;
        self.issue_execution_contract_with_fhs_policy(
            ucc,
            lifecycle,
            policy_engine,
            policy_decision,
            trust_zone,
            idempotency_key,
            resource_budget,
            fhs_mount_policy,
            timeout_ms,
        )
    }

    /// Executa um componente exigindo `BaselinePass == true` verificado pelo `PolicyEngine`
    /// sempre que `ec.fhs_mount_policy.boot == BootMountMode::RoDigestVerified` (`SEC-T-012`).
    pub fn execute_with_security_baseline<F>(
        &mut self,
        ec: &ExecutionContract,
        lifecycle: &LifecycleRecord,
        event: &EventEnvelope,
        policy_engine: &PolicyEngine,
        baseline_verdict: Option<&SecurityBaselineVerdict>,
        executor: F,
    ) -> Result<ExecutionOutcome, UsfError>
    where
        F: FnOnce() -> Result<Vec<u8>, UsfError>,
    {
        self.verify_execution_contract(ec)?;
        enforce_security_baseline_for_boot_policy(
            &ec.fhs_mount_policy,
            policy_engine,
            baseline_verdict,
        )?;
        self.execute(ec, lifecycle, event, executor)
    }

    /// Emite um `ExecutionContract` (`EC`) autenticado vinculando explicitamente um
    /// `FhsMountPolicy` validado à `trust_zone` e incluído na atestação do Broker.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_execution_contract_with_fhs_policy(
        &mut self,
        ucc: &UniversalComponentContract,
        lifecycle: &LifecycleRecord,
        policy_engine: &PolicyEngine,
        policy_decision: &PolicyDecision,
        trust_zone: TrustZone,
        idempotency_key: impl Into<String>,
        resource_budget: ResourceBudget,
        fhs_mount_policy: FhsMountPolicy,
        timeout_ms: u64,
    ) -> Result<ExecutionContract, UsfError> {
        if lifecycle.is_cascade_blocked() || lifecycle.state == LifecycleState::Blocked {
            return Err(UsfError::CascadeBlocked {
                detail: format!(
                    "componente '{}' bloqueado por LC em estado {:?}",
                    ucc.component_id, lifecycle.state
                ),
            });
        }

        if ucc.lab_id == "LAB-10" && policy_decision.scope == ExecutionScope::Production {
            return Err(UsfError::Lab10ProductionDenied {
                detail: "ExecutionBroker bloqueou LAB-10 em escopo PRODUCTION (USF-I10)"
                    .to_string(),
            });
        }

        policy_engine.verify_decision(policy_decision)?;
        if policy_decision.lab_id != ucc.lab_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "PolicyDecision '{}' refere-se a '{}', divergindo de '{}'",
                    policy_decision.decision_id, policy_decision.lab_id, ucc.lab_id
                ),
            });
        }

        check_zone_budget(trust_zone, &resource_budget)?;
        fhs_mount_policy.validate(trust_zone)?;

        self.counter += 1;
        let execution_id = format!("exec-{:06}", self.counter);
        let mut ec = ExecutionContract {
            schema_version: SCHEMA_EC_V1.to_string(),
            execution_id,
            broker_id: self.broker_id.clone(),
            component_ref: ucc.artifact_ref.clone(),
            trust_zone,
            idempotency_key: idempotency_key.into(),
            resource_budget,
            fhs_mount_policy,
            timeout_ms,
            fail_closed: true,
            broker_attestation: None,
        };
        ec.validate()?;
        ec.broker_attestation = Some(self.compute_attestation(&ec)?);
        Ok(ec)
    }

    /// Verifica se o `EC` foi autenticamente emitido por este `ExecutionBroker`
    /// usando envelope Ed25519 com `key_id` e `revocation_epoch` (`USF-I04`, `AOS-AUTH-001`).
    pub fn verify_execution_contract(&self, ec: &ExecutionContract) -> Result<(), UsfError> {
        ec.validate()?;
        if ec.broker_id != self.broker_id {
            return Err(UsfError::BrokerRequired {
                detail: format!(
                    "EC '{}' aponta para broker '{}', divergindo de '{}' (USF-I04)",
                    ec.execution_id, ec.broker_id, self.broker_id
                ),
            });
        }
        let Some(ref tag) = ec.broker_attestation else {
            return Err(UsfError::BrokerRequired {
                detail: format!(
                    "EC '{}' não possui atestação emitida pelo ExecutionBroker (USF-I04)",
                    ec.execution_id
                ),
            });
        };
        let parts: Vec<&str> = tag.split(':').collect();
        if parts.len() != 4 || parts[0] != "aos-ed25519" {
            return Err(UsfError::BrokerRequired {
                detail: format!(
                    "EC '{}' possui envelope de atestação inválido ou legado sem Ed25519/key_id (USF-I04)",
                    ec.execution_id
                ),
            });
        }
        let key_id = parts[1];
        let epoch_str =
            parts[2]
                .strip_prefix("epoch-")
                .ok_or_else(|| UsfError::BrokerRequired {
                    detail: format!(
                        "EC '{}' possui revocation_epoch malformado na atestação (USF-I04)",
                        ec.execution_id
                    ),
                })?;
        let attested_epoch: u64 = epoch_str.parse().map_err(|_| UsfError::BrokerRequired {
            detail: format!(
                "EC '{}' possui revocation_epoch inválido na atestação (USF-I04)",
                ec.execution_id
            ),
        })?;
        let current_epoch = self.current_revocation_epoch()?;
        if attested_epoch < current_epoch {
            return Err(UsfError::BrokerRequired {
                detail: format!(
                    "EC '{}' emitido em revocation_epoch defasado ({attested_epoch} < {current_epoch}) (AUTH-G0-02)",
                    ec.execution_id
                ),
            });
        }
        let sig = DecisionSignature {
            algorithm: "Ed25519".to_string(),
            key_id: key_id.to_string(),
            signature: parts[3].to_string(),
        };
        let mut unsigned = ec.clone();
        unsigned.broker_attestation = None;
        let canonical = canonicalize_struct(&unsigned)?;
        let material =
            format!("{AOS_AUTH_001_EC_DOMAIN}:{key_id}:epoch-{attested_epoch}:{canonical}");
        verify_ed25519_sig(
            &sig,
            material.as_bytes(),
            &self.verifying_keys,
            "AOS-AUTH-001/ExecutionContract",
        )
        .map_err(|_| UsfError::BrokerRequired {
            detail: format!(
                "EC '{}' possui atestação Ed25519 inválida ou forjada (USF-I04)",
                ec.execution_id
            ),
        })?;
        check_zone_budget(ec.trust_zone, &ec.resource_budget)?;
        Ok(())
    }

    /// Verifica `EC` autenticado e autoriza um acesso FHS sob `ec.fhs_mount_policy` via
    /// `PolicyEngine` (*fail-closed*).
    pub fn authorize_fhs_access(
        &self,
        ec: &ExecutionContract,
        policy_engine: &PolicyEngine,
        req: &FhsAccessRequest,
        approved_settings: Option<(&SettingsIntent, &PolicyDecision)>,
    ) -> Result<(), UsfError> {
        self.verify_execution_contract(ec)?;
        if req.caller_zone != ec.trust_zone {
            return Err(UsfError::FhsMountDenied {
                path: req.path.clone(),
                operation: req.operation,
                detail: format!(
                    "caller_zone ({:?}) diverge de EC.trust_zone ({:?})",
                    req.caller_zone, ec.trust_zone
                ),
            });
        }
        policy_engine.authorize_fhs_access(&ec.fhs_mount_policy, req, approved_settings)
    }

    /// Executa um componente após validar `EC`, `LC`, `EventEnvelope` e todas as
    /// solicitações de acesso FHS declaradas (*fail-closed* antes de acionar `executor`).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_with_fhs_checks<F>(
        &mut self,
        ec: &ExecutionContract,
        lifecycle: &LifecycleRecord,
        event: &EventEnvelope,
        policy_engine: &PolicyEngine,
        fhs_requests: &[FhsAccessRequest],
        approved_settings: Option<(&SettingsIntent, &PolicyDecision)>,
        executor: F,
    ) -> Result<ExecutionOutcome, UsfError>
    where
        F: FnOnce() -> Result<Vec<u8>, UsfError>,
    {
        for req in fhs_requests {
            self.authorize_fhs_access(ec, policy_engine, req, approved_settings)?;
        }
        self.execute(ec, lifecycle, event, executor)
    }

    /// Verifica *fail-closed* se `replacement` pode substituir `existing` mantendo
    /// compatibilidade estrita de `PortContract` (`PC`) e autorização de `PolicyDecision`
    /// (`USF-I16`).
    pub fn verify_component_substitution(
        &self,
        existing: &UniversalComponentContract,
        replacement: &UniversalComponentContract,
        policy_engine: &PolicyEngine,
        policy_decision: &PolicyDecision,
        evidences: &[EvidenceContract],
    ) -> Result<(), UsfError> {
        policy_engine.verify_decision(policy_decision)?;
        if policy_decision.lab_id != replacement.lab_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "PolicyDecision '{}' refere-se a '{}', divergindo do substituto '{}' (USF-I16)",
                    policy_decision.decision_id, policy_decision.lab_id, replacement.lab_id
                ),
            });
        }
        check_component_substitution(existing, replacement, evidences)
    }

    /// Executa um componente exclusivamente mediante `EC` emitido por este Broker,
    /// enforçando `LC`, `EventEnvelope`, monotonicidade estrita de `sequence_no`
    /// e idempotência (`ERR_IDEMPOTENCY_CONFLICT`).
    pub fn execute<F>(
        &mut self,
        ec: &ExecutionContract,
        lifecycle: &LifecycleRecord,
        event: &EventEnvelope,
        executor: F,
    ) -> Result<ExecutionOutcome, UsfError>
    where
        F: FnOnce() -> Result<Vec<u8>, UsfError>,
    {
        self.verify_execution_contract(ec)?;
        event.validate()?;

        if lifecycle.is_cascade_blocked() || lifecycle.state == LifecycleState::Blocked {
            return Err(UsfError::CascadeBlocked {
                detail: format!(
                    "execução recusada: sujeito '{}' está em estado {:?}",
                    lifecycle.subject_id, lifecycle.state
                ),
            });
        }
        if event.idempotency_key != ec.idempotency_key {
            return Err(UsfError::SchemaValidation {
                detail: "EventEnvelope.idempotency_key diverge de EC.idempotency_key".to_string(),
            });
        }

        let stream_id = &ec.execution_id;
        let last_seq = self.last_sequence_by_stream.get(stream_id).copied();
        if event.sequence_no == 0 {
            return Err(UsfError::NonMonotonicSequence {
                stream_id: stream_id.clone(),
                last_sequence: last_seq,
                received_sequence: 0,
                detail: "EventEnvelope.sequence_no zerado (0) rejeitado fail-closed".to_string(),
            });
        }
        if let Some(prev) = last_seq {
            if event.sequence_no <= prev {
                return Err(UsfError::NonMonotonicSequence {
                    stream_id: stream_id.clone(),
                    last_sequence: Some(prev),
                    received_sequence: event.sequence_no,
                    detail: format!(
                        "EventEnvelope.sequence_no deve ser estritamente maior que {prev}"
                    ),
                });
            }
        }

        // 1. Consulta idempotência no ledger durável em disco antes de qualquer despacho.
        if let Some(snapshot) = self
            .effect_ledger
            .lookup_idempotency(&ec.idempotency_key)
            .map_err(map_ledger_error)?
        {
            if snapshot.arguments_digest != event.payload_digest {
                return Err(UsfError::IdempotencyConflict {
                    key: ec.idempotency_key.clone(),
                    expected_digest: snapshot.arguments_digest,
                    actual_digest: event.payload_digest.clone(),
                });
            }
            if snapshot.current_state == EffectState::Completed {
                let output_digest =
                    snapshot
                        .output_digest
                        .ok_or_else(|| UsfError::ExecutionFailed {
                            detail: format!(
                                "efeito '{}' em COMPLETED sem output_digest persistido no ledger",
                                snapshot.effect_id
                            ),
                        })?;
                let output_bytes =
                    snapshot
                        .output_bytes
                        .ok_or_else(|| UsfError::ExecutionFailed {
                            detail: format!(
                                "efeito '{}' em COMPLETED sem output_bytes persistido no ledger",
                                snapshot.effect_id
                            ),
                        })?;
                self.last_sequence_by_stream
                    .insert(stream_id.clone(), event.sequence_no);
                return Ok(ExecutionOutcome {
                    execution_id: ec.execution_id.clone(),
                    output_digest,
                    output_bytes,
                    replayed_from_idempotency: true,
                });
            }
            if snapshot.current_state == EffectState::Revoked {
                return Err(UsfError::CascadeBlocked {
                    detail: format!(
                        "execução recusada: efeito '{}' está em estado REVOKED (AUTHORIZATION_REVOKED)",
                        snapshot.effect_id
                    ),
                });
            }
        }

        // 2. Persiste EffectIntentRecord em INTENT_DURABLE com fsync antes de invocar executor() (AOS-I06).
        self.attempt_counter += 1;
        let effect_id = format!("{}:attempt-{}", ec.execution_id, self.attempt_counter);
        let message_id = if event.event_id == ec.idempotency_key {
            return Err(UsfError::SchemaValidation {
                detail: "EventEnvelope.event_id (message_id) não pode ser igual a idempotency_key (AOS-EFFECT-001 §6.2)".to_string(),
            });
        } else {
            event.event_id.clone()
        };
        let executor_identity = self.executor_identity();
        let now_ns = self.clock.now_ms().saturating_mul(1_000_000);

        let intent = EffectIntentRecord::new(
            &effect_id,
            message_id,
            &ec.idempotency_key,
            IdempotencyMode::IdempotentKeyed,
            &event.payload_digest,
            &ec.schema_version,
            &executor_identity,
            &event.producer_identity,
            now_ns,
        )
        .map_err(map_ledger_error)?;

        let confirmation = self
            .effect_ledger
            .persist_intent_durable(&intent)
            .map_err(map_ledger_error)?;
        if !confirmation.fsync_confirmed
            || confirmation.record_digest != intent.record_digest
            || !self
                .effect_ledger
                .is_intent_durable(&effect_id)
                .map_err(map_ledger_error)?
        {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "despacho bloqueado (AOS-I06): INTENT_DURABLE sem confirmação durável de fsync para '{effect_id}'"
                ),
            });
        }

        // 3. Transição INTENT_DURABLE -> DISPATCHING antes de invocar executor().
        let dispatch_transition = EffectTransitionRecord::new(
            &effect_id,
            2,
            EffectState::IntentDurable,
            EffectState::Dispatching,
            confirmation.record_digest,
            &executor_identity,
            *blake3::hash(format!("dispatch:{effect_id}").as_bytes()).as_bytes(),
            self.clock.now_ms().saturating_mul(1_000_000),
        )
        .map_err(map_ledger_error)?;
        let dispatch_digest = self
            .effect_ledger
            .append_transition(&dispatch_transition)
            .map_err(map_ledger_error)?;

        // 4. Invoca executor() somente após INTENT_DURABLE confirmado em disco.
        let start_ms = self.clock.now_ms();
        let exec_result = executor();
        let end_ms = self.clock.now_ms();
        let end_ns = end_ms.saturating_mul(1_000_000);

        let Some(elapsed_ms) = end_ms.checked_sub(start_ms) else {
            let fail_tr = EffectTransitionRecord::new(
                &effect_id,
                3,
                EffectState::Dispatching,
                EffectState::Failed,
                dispatch_digest,
                &executor_identity,
                *blake3::hash(b"non-monotonic-clock").as_bytes(),
                end_ns,
            )
            .map_err(map_ledger_error)?;
            let _ = self.effect_ledger.append_transition(&fail_tr);
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "relógio não monotônico detectado durante execução '{}' (início={}ms, fim={}ms)",
                    ec.execution_id, start_ms, end_ms
                ),
            });
        };

        if elapsed_ms > ec.timeout_ms {
            let timeout_tr = EffectTransitionRecord::new(
                &effect_id,
                3,
                EffectState::Dispatching,
                EffectState::Failed,
                dispatch_digest,
                &executor_identity,
                *blake3::hash(format!("timeout:{elapsed_ms}>{}", ec.timeout_ms).as_bytes())
                    .as_bytes(),
                end_ns,
            )
            .map_err(map_ledger_error)?;
            let _ = self.effect_ledger.append_transition(&timeout_tr);
            return Err(UsfError::ExecutionTimeout {
                execution_id: ec.execution_id.clone(),
                timeout_ms: ec.timeout_ms,
                elapsed_ms,
            });
        }

        let output_bytes = match exec_result {
            Ok(bytes) => bytes,
            Err(err) => {
                let fail_tr = EffectTransitionRecord::new(
                    &effect_id,
                    3,
                    EffectState::Dispatching,
                    EffectState::Failed,
                    dispatch_digest,
                    &executor_identity,
                    *blake3::hash(err.to_string().as_bytes()).as_bytes(),
                    end_ns,
                )
                .map_err(map_ledger_error)?;
                let _ = self.effect_ledger.append_transition(&fail_tr);
                return Err(err);
            }
        };

        // 5. Transições DISPATCHING -> ACKNOWLEDGED -> OUTCOME_PENDING -> COMPLETED via OutcomeReport (ATK-M08 != ATK-M06).
        let output_digest = sha256_digest(&output_bytes);
        let evidence_digest = *blake3::hash(&output_bytes).as_bytes();

        let ack_transition = EffectTransitionRecord::new(
            &effect_id,
            3,
            EffectState::Dispatching,
            EffectState::Acknowledged,
            dispatch_digest,
            &executor_identity,
            evidence_digest,
            end_ns,
        )
        .map_err(map_ledger_error)?;
        let ack_digest = self
            .effect_ledger
            .append_transition(&ack_transition)
            .map_err(map_ledger_error)?;

        let pending_transition = EffectTransitionRecord::new(
            &effect_id,
            4,
            EffectState::Acknowledged,
            EffectState::OutcomePending,
            ack_digest,
            &executor_identity,
            evidence_digest,
            end_ns,
        )
        .map_err(map_ledger_error)?;
        let pending_digest = self
            .effect_ledger
            .append_transition(&pending_transition)
            .map_err(map_ledger_error)?;

        let outcome_report = SignedOutcomeReport::sign_with_key(
            &effect_id,
            pending_digest,
            &executor_identity,
            &self.verifier_identity,
            &self.verifier_signing_key,
            EffectState::Completed,
            evidence_digest,
            Some(output_digest.clone()),
            end_ns,
        )
        .map_err(map_ledger_error)?;

        self.effect_ledger
            .commit_verified_outcome(&outcome_report, &self.verifier_identity)
            .map_err(map_ledger_error)?;
        self.effect_ledger
            .store_completed_output(&effect_id, &output_digest, &output_bytes)
            .map_err(map_ledger_error)?;

        self.last_sequence_by_stream
            .insert(stream_id.clone(), event.sequence_no);

        Ok(ExecutionOutcome {
            execution_id: ec.execution_id.clone(),
            output_digest,
            output_bytes,
            replayed_from_idempotency: false,
        })
    }

    fn compute_attestation(&self, ec: &ExecutionContract) -> Result<String, UsfError> {
        let mut unsigned = ec.clone();
        unsigned.broker_attestation = None;
        let canonical = canonicalize_struct(&unsigned)?;
        let epoch = self.current_revocation_epoch()?;
        let material = format!(
            "{AOS_AUTH_001_EC_DOMAIN}:{}:epoch-{epoch}:{canonical}",
            self.key_id
        );
        let sig = self.signing_key.sign(material.as_bytes());
        Ok(format!(
            "aos-ed25519:{}:epoch-{epoch}:{}",
            self.key_id,
            hex::encode(sig.to_bytes())
        ))
    }
}

impl AosAuthContract for ExecutionBroker {
    fn verify_and_reserve_intent(
        &self,
        decision: &AosAuthDecision,
        dispatch: &AosDispatchRequest,
        observed_process: &ProcessStartIdentity,
    ) -> Result<IntentDurableReservation, UsfError> {
        if decision.contract_version != AOS_AUTH_001_VERSION
            || dispatch.contract_version != AOS_AUTH_001_VERSION
        {
            return Err(UsfError::SchemaValidation {
                detail: format!("contract_version incompatível: esperado '{AOS_AUTH_001_VERSION}'"),
            });
        }
        if decision.verdict != AosAuthVerdict::Allow {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "AosAuthDecision '{}' não autoriza execução (verdict={:?})",
                    decision.decision_id, decision.verdict
                ),
            });
        }
        if decision.canonicalization_profile != AOS_AUTH_001_CANONICALIZATION_PROFILE {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "canonicalization_profile '{}' inválido (esperado '{AOS_AUTH_001_CANONICALIZATION_PROFILE}') (AUTH-G0-01)",
                    decision.canonicalization_profile
                ),
            });
        }
        if decision.nonce.len() < 16 || decision.nonce.len() > 128 {
            return Err(UsfError::SchemaValidation {
                detail: "AosAuthDecision.nonce fora do intervalo [16, 128] (AUTH-G0-02)"
                    .to_string(),
            });
        }
        decision.process_start_identity.validate()?;
        dispatch.process_start_identity.validate()?;
        observed_process.validate()?;

        // 1. Verificar assinatura Ed25519 + key_id da decisão (AUTH-G0-01).
        verify_decision_signature(decision, &self.verifying_keys)?;

        // 2. ATK-M06 recalcula e compara arguments_digest sobre JCS/RFC 8785 com separador
        //    de domínio AOS-AUTH-001:ARGS:v1 antes de INTENT_DURABLE (AUTH-G0-01).
        let actual_arguments_digest = compute_arguments_digest(&dispatch.arguments)?;
        if actual_arguments_digest != decision.arguments_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "troca de parâmetros detectada em ATK-M06: arguments_digest esperado '{}', recalculado '{}' (AUTH-G0-01)",
                    decision.arguments_digest, actual_arguments_digest
                ),
            });
        }

        // 3. Correlação estrita Decision <-> Dispatch e identidade de processo anti-TOCTOU/PID-reuse (AUTH-G0-02).
        if dispatch.request_id != decision.request_id
            || dispatch.decision_id != decision.decision_id
            || dispatch.capability_id != decision.capability_id
            || dispatch.capability_digest != decision.capability_digest
            || dispatch.revocation_epoch != decision.revocation_epoch
            || dispatch.nonce != decision.nonce
            || dispatch.target_resource != decision.target_resource
            || dispatch.action != decision.action
        {
            return Err(UsfError::PolicyDenied {
                detail: "divergência entre AosAuthDecision e AosDispatchRequest rejeitada fail-closed (AUTH-G0-02)"
                    .to_string(),
            });
        }
        if dispatch.process_start_identity != decision.process_start_identity
            || observed_process != &decision.process_start_identity
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "reuso de PID ou divergência de process_start_identity detectada (pid={}, start_time_ns={}) (AUTH-G0-02)",
                    observed_process.pid, observed_process.start_time_ns
                ),
            });
        }

        // 4. Relógio monotônico enforced (AUTH-G0-04): wall_clock_expires_at é apenas auditoria.
        let now_ns = self.clock.now_ns();
        if now_ns > decision.monotonic_deadline_ns {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "decisão '{}' expirada no relógio monotônico ({now_ns}ns > {}ns) (AUTH-G0-04)",
                    decision.decision_id, decision.monotonic_deadline_ns
                ),
            });
        }
        parse_utc_timestamp(&decision.wall_clock_expires_at).map_err(|_| {
            UsfError::SchemaValidation {
                detail: "AosAuthDecision.wall_clock_expires_at inválido (AUTH-G0-04)".to_string(),
            }
        })?;

        // 5. Aprovação humana vinculada à tupla completa (AUTH-G0-04).
        if decision.requires_human_approval
            || decision.approval_reference.is_some()
            || dispatch.approval_reference.is_some()
        {
            let Some(ref approval) = dispatch.approval_reference else {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "decisão '{}' exige approval_reference assinada para despacho (AUTH-G0-04)",
                        decision.decision_id
                    ),
                });
            };
            if let Some(ref decision_approval) = decision.approval_reference {
                if decision_approval != approval {
                    return Err(UsfError::PolicyDenied {
                        detail: "approval_reference no despacho diverge da aprovação vinculada à decisão (AUTH-G0-04)"
                            .to_string(),
                    });
                }
            }
            verify_approval_signature(approval, &self.approver_keys)?;
            if approval.request_id != dispatch.request_id
                || approval.arguments_digest != actual_arguments_digest
                || approval.target_resource != dispatch.target_resource
                || approval.action != dispatch.action
                || approval.monotonic_deadline_ns != decision.monotonic_deadline_ns
            {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "replay ou desvinculação de approval_reference detectado para request_id '{}' (AUTH-G0-04)",
                        dispatch.request_id
                    ),
                });
            }
        }

        // 6. Ponto único de linearização atômica AUTHORIZED -> INTENT_DURABLE (AUTH-G0-02, AUTH-G0-03).
        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;

        if decision.revocation_epoch < state.revocation_epoch {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "revocation_epoch defasado rejeitado fail-closed ({} < {}) (AUTH-G0-02)",
                    decision.revocation_epoch, state.revocation_epoch
                ),
            });
        }
        if state.used_nonces.contains(&decision.nonce) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "replay de nonce '{}' rejeitado fail-closed (AUTH-G0-02)",
                    decision.nonce
                ),
            });
        }

        let current_epoch = state.revocation_epoch;
        {
            let Some(lease) = state.leases.get(&decision.capability_id) else {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "ArkheCapability '{}' inexistente no broker (AUTH-G0-03)",
                        decision.capability_id
                    ),
                });
            };

            if lease.capability.capability_digest != decision.capability_digest {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "capability_digest divergente para '{}' (AUTH-G0-02)",
                        decision.capability_id
                    ),
                });
            }
            if lease.capability.revocation_epoch < current_epoch {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "ArkheCapability '{}' revogada (epoch {} < {}) (AUTH-G0-02)",
                        lease.capability.capability_id,
                        lease.capability.revocation_epoch,
                        current_epoch
                    ),
                });
            }
            if lease.capability.delegation_depth > lease.capability.max_delegation_depth {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "ArkheCapability '{}' viola max_delegation_depth (AUTH-G0-03)",
                        lease.capability.capability_id
                    ),
                });
            }
        }

        // Verificação atômica de revogação em W3C Bitstring Status List v1.0 sob o mesmo
        // lock de linearização (antes de consumir `max_uses` ou gravar `INTENT_DURABLE`) (`ADV-SA-04`).
        verify_capability_chain_bitstring_revocation(&mut state, &decision.capability_id)?;

        let Some(lease) = state.leases.get_mut(&decision.capability_id) else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ArkheCapability '{}' inexistente no broker (AUTH-G0-03)",
                    decision.capability_id
                ),
            });
        };
        if lease.consumed_uses >= lease.capability.max_uses {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "limite atômico max_uses ({}) esgotado para '{}' na transição AUTHORIZED->INTENT_DURABLE (AUTH-G0-03)",
                    lease.capability.max_uses, lease.capability.capability_id
                ),
            });
        }

        let next_token = lease.consumed_uses.saturating_add(1);
        lease.consumed_uses = next_token;
        let max_uses = lease.capability.max_uses;

        let reservation = IntentDurableReservation {
            transition: AOS_AUTH_001_INTENT_TRANSITION.to_string(),
            capability_id: decision.capability_id.clone(),
            capability_digest: decision.capability_digest.clone(),
            decision_id: decision.decision_id.clone(),
            request_id: decision.request_id.clone(),
            nonce: decision.nonce.clone(),
            use_sequence_token: next_token,
            max_uses,
            arguments_digest: actual_arguments_digest,
            reserved_at_monotonic_ns: now_ns,
        };
        state.used_nonces.insert(decision.nonce.clone());
        state.intent_ledger.push(reservation.clone());
        Ok(reservation)
    }

    fn bind_bitstring_status_revocation(
        &self,
        capability_id: &str,
        binding: BitstringStatusBinding,
        verifier: Arc<dyn W3cBitstringRevocationVerifier>,
    ) -> Result<(), UsfError> {
        binding.validate()?;
        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        if !state.leases.contains_key(capability_id) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ArkheCapability '{capability_id}' não registrada no broker para vínculo W3C Bitstring Status List ({ADV_SA_04_CONTROL_ID})"
                ),
            });
        }
        if let Some((existing, _)) = state.bitstring_revocation_bindings.get(capability_id) {
            if binding.minimum_sequence < existing.minimum_sequence {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "rollback de minimum_sequence rejeitado fail-closed para '{capability_id}' ({} < {}) ({ADV_SA_04_CONTROL_ID})",
                        binding.minimum_sequence, existing.minimum_sequence
                    ),
                });
            }
        }
        state
            .bitstring_revocation_bindings
            .insert(capability_id.to_string(), (binding, verifier));
        Ok(())
    }
}

fn require_non_empty_field(value: &str, field: &str, plane: &str) -> Result<(), UsfError> {
    if value.trim().is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: format!("{plane}: campo obrigatório '{field}' não pode ser vazio"),
        });
    }
    Ok(())
}

fn is_valid_prefixed_digest(value: &str) -> bool {
    if let Some(hex_part) = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("blake3:"))
    {
        hex_part.len() == 64
            && hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    } else {
        false
    }
}

fn is_valid_lower_hex_len(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_p8_identity_binding_pure(
    binding: &AosIdentityBindingRecord,
    current_revocation_epoch: u64,
) -> Result<&AuthTokenReference, UsfError> {
    const PLANE: &str = "P8/AOS-IDENTITY-BINDING-001";

    if binding.schema_version != AOS_IDENTITY_BINDING_SCHEMA_VERSION {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: schema_version '{}' inválido (esperado '{AOS_IDENTITY_BINDING_SCHEMA_VERSION}')",
                binding.schema_version
            ),
        });
    }
    if binding.contract_id != AOS_IDENTITY_BINDING_CONTRACT_ID {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: contract_id '{}' inválido (esperado '{AOS_IDENTITY_BINDING_CONTRACT_ID}')",
                binding.contract_id
            ),
        });
    }
    binding
        .immutable_contract_refs
        .validate_fail_closed(PLANE)?;
    require_non_empty_field(&binding.binding_id, "binding_id", PLANE)?;
    require_non_empty_field(&binding.canonical_agent_id, "canonical_agent_id", PLANE)?;
    require_non_empty_field(
        &binding.key_possession_proof_ref,
        "key_possession_proof_ref",
        PLANE,
    )?;
    require_non_empty_field(&binding.binding_policy_id, "binding_policy_id", PLANE)?;
    require_non_empty_field(
        &binding.binding_policy_version,
        "binding_policy_version",
        PLANE,
    )?;
    if let Some(ref workload_ref) = binding.workload_attestation_ref {
        require_non_empty_field(workload_ref, "workload_attestation_ref", PLANE)?;
    }
    if let Some(ref device_ref) = binding.device_attestation_ref {
        require_non_empty_field(device_ref, "device_attestation_ref", PLANE)?;
    }

    // Invariante UCF-I01: ProtocolIdentity != ArkheAuthority.
    if binding.grants_arkhe_authority {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: grants_arkhe_authority=true rejeitado fail-closed (UCF-I01: ProtocolIdentity != ArkheAuthority)"
            ),
        });
    }

    if matches!(
        binding.binding_lifecycle_state,
        IdentityLifecycleState::Revoked | IdentityLifecycleState::Unknown
    ) && binding.authority_token_ref.is_some()
    {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: authority_token_ref não pode ser não-nulo em estado {:?} (UCF-I01)",
                binding.binding_lifecycle_state
            ),
        });
    }

    if !binding.is_verified_in_scope() {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: binding_lifecycle_state {:?} bloqueado para despacho (exige VERIFIED_IN_SCOPE)",
                binding.binding_lifecycle_state
            ),
        });
    }

    if let Some(ref scope) = binding.binding_scope {
        if scope.scope_kind == IdentityBindingScopeKind::Universal {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "{PLANE}: vínculo universal proibido para binding_id '{}' (scope_kind=UNIVERSAL)",
                    binding.binding_id
                ),
            });
        }
        if is_universal_or_wildcard_scope(&scope.scope_id) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "{PLANE}: vínculo universal ou curinga proibido em binding_scope.scope_id '{}'",
                    scope.scope_id
                ),
            });
        }
        if scope.allowed_target_resources.is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "{PLANE}: binding_scope.allowed_target_resources não pode ser vazio"
                ),
            });
        }
        for resource in &scope.allowed_target_resources {
            if is_universal_or_wildcard_scope(resource) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "{PLANE}: vínculo universal proibido em binding_scope: recurso alvo '{resource}' contém curinga ou escopo global"
                    ),
                });
            }
        }
    }

    if binding.binding_revocation_epoch < 1
        || binding.binding_revocation_epoch < current_revocation_epoch
    {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: binding_revocation_epoch ({}) defasado perante época atual ({current_revocation_epoch})",
                binding.binding_revocation_epoch
            ),
        });
    }

    let issued_at =
        parse_utc_timestamp(&binding.issued_at_utc).map_err(|_| UsfError::SchemaValidation {
            detail: format!("{PLANE}: issued_at_utc inválido"),
        })?;
    let expires_at =
        parse_utc_timestamp(&binding.expires_at_utc).map_err(|_| UsfError::SchemaValidation {
            detail: format!("{PLANE}: expires_at_utc inválido"),
        })?;
    if expires_at <= issued_at {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: janela temporal expirada ou invertida (expires_at_utc <= issued_at_utc)"
            ),
        });
    }

    if binding.protocol_identities.is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: format!("{PLANE}: protocol_identities não pode ser vazio"),
        });
    }

    let mut seen_claims = BTreeSet::new();
    for claim in &binding.protocol_identities {
        require_non_empty_field(&claim.identity_value, "identity_value", PLANE)?;
        require_non_empty_field(&claim.verification_method, "verification_method", PLANE)?;
        require_non_empty_field(&claim.claim_issuer, "claim_issuer", PLANE)?;
        require_non_empty_field(&claim.trust_domain, "trust_domain", PLANE)?;
        if is_universal_or_wildcard_scope(&claim.trust_domain) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "{PLANE}: trust_domain universal ou curinga '{}' rejeitado fail-closed",
                    claim.trust_domain
                ),
            });
        }
        let not_before = parse_utc_timestamp(&claim.validity_not_before_utc).map_err(|_| {
            UsfError::SchemaValidation {
                detail: format!("{PLANE}: validity_not_before_utc inválido"),
            }
        })?;
        let not_after = parse_utc_timestamp(&claim.validity_not_after_utc).map_err(|_| {
            UsfError::SchemaValidation {
                detail: format!("{PLANE}: validity_not_after_utc inválido"),
            }
        })?;
        if not_after <= not_before {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "{PLANE}: credencial '{}' com janela temporal inválida (not_after <= not_before)",
                    claim.identity_value
                ),
            });
        }
        if let Some(ref digest) = claim.artifact_digest {
            if !is_valid_prefixed_digest(digest) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "{PLANE}: artifact_digest '{digest}' inválido (esperado sha256:/blake3: + 64 hex)"
                    ),
                });
            }
        }
        let canonical_claim = canonicalize_struct(claim)?;
        if !seen_claims.insert(canonical_claim) {
            return Err(UsfError::SchemaValidation {
                detail: format!("{PLANE}: declaração duplicada em protocol_identities"),
            });
        }
    }

    let Some(ref auth_ref) = binding.authority_token_ref else {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: despacho bloqueado sem authority_token_ref emitido por AOS-AUTH-001 (UCF-I01)"
            ),
        });
    };
    if auth_ref.auth_contract_id != AOS_CORE_AUTH_CONTRACT_ID {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: authority_token_ref.auth_contract_id '{}' inválido",
                auth_ref.auth_contract_id
            ),
        });
    }
    require_non_empty_field(&auth_ref.auth_decision_id, "auth_decision_id", PLANE)?;
    require_non_empty_field(&auth_ref.auth_capability_id, "auth_capability_id", PLANE)?;
    if !is_valid_prefixed_digest(&auth_ref.auth_decision_digest) {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: authority_token_ref.auth_decision_digest '{}' inválido",
                auth_ref.auth_decision_digest
            ),
        });
    }

    Ok(auth_ref)
}

fn validate_p7_hlc_causality_pure(
    causality: &AosCausalityRecord,
    observed_physical_ms: u64,
    last_watermark: Option<(u64, u64)>,
) -> Result<(), UsfError> {
    const PLANE: &str = "P7-HLC/AOS-CAUSALITY-001";

    if causality.schema_version != AOS_CAUSALITY_SCHEMA_VERSION {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: schema_version '{}' inválido (esperado '{AOS_CAUSALITY_SCHEMA_VERSION}')",
                causality.schema_version
            ),
        });
    }
    if causality.contract_id != AOS_CAUSALITY_CONTRACT_ID {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: contract_id '{}' inválido (esperado '{AOS_CAUSALITY_CONTRACT_ID}')",
                causality.contract_id
            ),
        });
    }
    causality
        .immutable_contract_refs
        .validate_fail_closed(PLANE)?;
    require_non_empty_field(&causality.causality_record_id, "causality_record_id", PLANE)?;
    require_non_empty_field(&causality.event_ref, "event_ref", PLANE)?;
    require_non_empty_field(&causality.consistency_domain, "consistency_domain", PLANE)?;

    // Invariante UCF-I13: Trace Correlation != Causal Order.
    if causality.trace_correlation_implies_causal_order {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: trace_correlation_implies_causal_order=true rejeitado fail-closed (UCF-I13)"
            ),
        });
    }

    require_non_empty_field(&causality.hlc.hlc_node_id, "hlc.hlc_node_id", PLANE)?;
    if causality.hlc.hlc_physical_ms == 0 {
        return Err(UsfError::SchemaValidation {
            detail: format!("{PLANE}: hlc.hlc_physical_ms deve ser >= 1"),
        });
    }
    if causality.hlc.max_physical_drift_ms == 0 {
        return Err(UsfError::SchemaValidation {
            detail: format!("{PLANE}: hlc.max_physical_drift_ms deve ser >= 1"),
        });
    }
    let physical_drift_ms = causality.hlc.hlc_physical_ms.abs_diff(observed_physical_ms);
    if physical_drift_ms > causality.hlc.max_physical_drift_ms {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: deriva física do HLC ({physical_drift_ms}ms) excede max_physical_drift_ms ({}ms)",
                causality.hlc.max_physical_drift_ms
            ),
        });
    }

    let current_hlc = (
        causality.hlc.hlc_physical_ms,
        causality.hlc.hlc_logical_counter,
    );
    if let Some(prev_hlc) = last_watermark {
        if current_hlc <= prev_hlc {
            return Err(UsfError::NonMonotonicSequence {
                stream_id: format!(
                    "{}:{}",
                    causality.consistency_domain, causality.hlc.hlc_node_id
                ),
                last_sequence: Some(prev_hlc.1),
                received_sequence: current_hlc.1,
                detail: format!(
                    "{PLANE}: regressão ou duplicidade de HLC rejeitada fail-closed (recebido {:?} <= anterior {:?})",
                    current_hlc, prev_hlc
                ),
            });
        }
    }

    require_non_empty_field(
        &causality.causal_frontier_ref.frontier_id,
        "causal_frontier_ref.frontier_id",
        PLANE,
    )?;
    if causality.causal_frontier_ref.replica_count == 0 {
        return Err(UsfError::SchemaValidation {
            detail: format!("{PLANE}: causal_frontier_ref.replica_count deve ser >= 1"),
        });
    }
    if !is_valid_prefixed_digest(&causality.causal_frontier_ref.frontier_digest) {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: causal_frontier_ref.frontier_digest '{}' inválido",
                causality.causal_frontier_ref.frontier_digest
            ),
        });
    }

    if causality.causal_parent_event_ids.is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: causal_parent_event_ids vazio rejeitado fail-closed para '{}'",
                causality.causality_record_id
            ),
        });
    }
    let mut seen_parents = BTreeSet::new();
    for parent in &causality.causal_parent_event_ids {
        require_non_empty_field(parent, "causal_parent_event_ids[]", PLANE)?;
        let trimmed = parent.trim();
        if trimmed == causality.event_ref {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "{PLANE}: autorreferência causal proibida em causal_parent_event_ids ('{}')",
                    causality.event_ref
                ),
            });
        }
        if !seen_parents.insert(trimmed) {
            return Err(UsfError::SchemaValidation {
                detail: format!("{PLANE}: pai causal duplicado '{trimmed}'"),
            });
        }
    }

    require_non_empty_field(
        &causality.trace_correlation.correlation_id,
        "trace_correlation.correlation_id",
        PLANE,
    )?;
    if !is_valid_lower_hex_len(&causality.trace_correlation.trace_id, 32) {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: trace_correlation.trace_id '{}' inválido (esperado 32 hex minúsculo)",
                causality.trace_correlation.trace_id
            ),
        });
    }
    if !is_valid_lower_hex_len(&causality.trace_correlation.span_id, 16) {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: trace_correlation.span_id '{}' inválido (esperado 16 hex minúsculo)",
                causality.trace_correlation.span_id
            ),
        });
    }

    if let Some(ref wall_time) = causality.observed_wall_time_utc {
        parse_utc_timestamp(wall_time).map_err(|_| UsfError::SchemaValidation {
            detail: format!("{PLANE}: observed_wall_time_utc inválido"),
        })?;
    }

    Ok(())
}

fn validate_p6_intent_and_outbox_pure(
    intent: &AosIntentRecord,
    existing_intent_for_k_idem: Option<&str>,
    min_generation_epoch: u64,
) -> Result<(), UsfError> {
    const PLANE: &str = "P6/AOS-INTENT-001";

    if intent.schema_version != AOS_INTENT_SCHEMA_VERSION {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: schema_version '{}' inválido (esperado '{AOS_INTENT_SCHEMA_VERSION}')",
                intent.schema_version
            ),
        });
    }
    if intent.contract_id != AOS_INTENT_CONTRACT_ID {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: contract_id '{}' inválido (esperado '{AOS_INTENT_CONTRACT_ID}')",
                intent.contract_id
            ),
        });
    }
    intent.immutable_contract_refs.validate_fail_closed(PLANE)?;
    require_non_empty_field(&intent.intent_id, "intent_id", PLANE)?;
    require_non_empty_field(&intent.lineage_id, "lineage_id", PLANE)?;
    require_non_empty_field(&intent.destination_id, "destination_id", PLANE)?;
    require_non_empty_field(&intent.identity_binding_ref, "identity_binding_ref", PLANE)?;
    require_non_empty_field(&intent.causality_record_ref, "causality_record_ref", PLANE)?;
    require_non_empty_field(&intent.auth_decision_ref, "auth_decision_ref", PLANE)?;
    require_non_empty_field(
        &intent.effect_ledger_ref.effect_intent_ref,
        "effect_ledger_ref.effect_intent_ref",
        PLANE,
    )?;

    if intent.redefines_effect_states {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: redefines_effect_states=true rejeitado fail-closed (AOS-INTENT-001 não redefine AOS-EFFECT-001)"
            ),
        });
    }

    if intent.effect_ledger_ref.effect_contract_id != AOS_CORE_EFFECT_CONTRACT_ID {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: effect_ledger_ref.effect_contract_id '{}' inválido",
                intent.effect_ledger_ref.effect_contract_id
            ),
        });
    }

    // Validação determinística de K_idem (`UCF-M17`).
    if intent.k_idem.domain_separator != AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: k_idem.domain_separator '{}' inválido (esperado '{AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR}')",
                intent.k_idem.domain_separator
            ),
        });
    }
    require_non_empty_field(
        &intent.k_idem.target_resource_id,
        "k_idem.target_resource_id",
        PLANE,
    )?;
    require_non_empty_field(
        &intent.k_idem.target_action_id,
        "k_idem.target_action_id",
        PLANE,
    )?;
    if intent.k_idem.intent_id != intent.intent_id
        || intent.k_idem.lineage_id != intent.lineage_id
        || intent.k_idem.destination_id != intent.destination_id
    {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: divergência entre campos de topo e k_idem (intent_id/lineage_id/destination_id)"
            ),
        });
    }
    if !is_valid_sha256_digest(&intent.k_idem.k_idem_digest) {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "{PLANE}: k_idem.k_idem_digest '{}' não segue formato sha256:<64 hex>",
                intent.k_idem.k_idem_digest
            ),
        });
    }
    let expected_k_idem = compute_aos_intent_k_idem(
        &intent.k_idem.intent_id,
        &intent.k_idem.lineage_id,
        &intent.k_idem.target_resource_id,
        &intent.k_idem.target_action_id,
        &intent.k_idem.destination_id,
    )?;
    if intent.k_idem.k_idem_digest != expected_k_idem {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: k_idem_digest divergente (recebido '{}', esperado '{expected_k_idem}')",
                intent.k_idem.k_idem_digest
            ),
        });
    }

    if let Some(prev_intent_id) = existing_intent_for_k_idem {
        if prev_intent_id != intent.intent_id {
            return Err(UsfError::IdempotencyConflict {
                key: intent.k_idem.k_idem_digest.clone(),
                expected_digest: prev_intent_id.to_string(),
                actual_digest: intent.intent_id.clone(),
            });
        }
    }

    // Validação de generation fencing monotônico (`P6` / `T-31`).
    require_non_empty_field(
        &intent.fencing_guard.fencing_token_id,
        "fencing_guard.fencing_token_id",
        PLANE,
    )?;
    require_non_empty_field(
        &intent.fencing_guard.fencing_scope_resource_id,
        "fencing_guard.fencing_scope_resource_id",
        PLANE,
    )?;
    if intent.fencing_guard.fencing_scope_resource_id != intent.k_idem.target_resource_id {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: fencing_guard.fencing_scope_resource_id ('{}') diverge de k_idem.target_resource_id ('{}')",
                intent.fencing_guard.fencing_scope_resource_id, intent.k_idem.target_resource_id
            ),
        });
    }
    if intent.fencing_guard.allow_stale_generation {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: fencing_guard.allow_stale_generation=true rejeitado fail-closed"
            ),
        });
    }
    if intent.fencing_guard.generation_epoch == 0 {
        return Err(UsfError::SchemaValidation {
            detail: format!("{PLANE}: fencing_guard.generation_epoch deve ser >= 1"),
        });
    }
    if intent.fencing_guard.generation_epoch < min_generation_epoch {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: generation fencing violado para '{}': geração obsoleta ({} < {min_generation_epoch})",
                intent.intent_id, intent.fencing_guard.generation_epoch
            ),
        });
    }

    // Validação do Transactional Outbox com fsync obrigatório antes do handoff.
    require_non_empty_field(
        &intent.outbox_record.outbox_id,
        "outbox_record.outbox_id",
        PLANE,
    )?;
    require_non_empty_field(
        &intent.outbox_record.local_tx_id,
        "outbox_record.local_tx_id",
        PLANE,
    )?;
    parse_utc_timestamp(&intent.outbox_record.committed_at_utc).map_err(|_| {
        UsfError::SchemaValidation {
            detail: format!("{PLANE}: outbox_record.committed_at_utc inválido"),
        }
    })?;
    if !intent.outbox_record.atomic_with_local_state {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "{PLANE}: outbox_record.atomic_with_local_state=false rejeitado fail-closed"
            ),
        });
    }
    match intent.outbox_record.outbox_status {
        OutboxStatus::CommittedToOutbox | OutboxStatus::HandoffReady => {
            if !intent.outbox_record.durable_fsync_confirmed {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "{PLANE}: outbox em {:?} exige durable_fsync_confirmed=true antes do despacho",
                        intent.outbox_record.outbox_status
                    ),
                });
            }
        }
        OutboxStatus::PendingLocalTx | OutboxStatus::CancelledBeforeHandoff => {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "{PLANE}: outbox em {:?} não está pronto para despacho externo",
                    intent.outbox_record.outbox_status
                ),
            });
        }
    }

    Ok(())
}

impl AgiProtocolVerifier for ExecutionBroker {
    fn verify_p8_identity_binding(
        &self,
        binding: &AosIdentityBindingRecord,
    ) -> Result<(), UsfError> {
        let current_epoch = self.current_revocation_epoch()?;
        validate_p8_identity_binding_pure(binding, current_epoch)?;
        Ok(())
    }

    fn verify_p7_hlc_causality(
        &self,
        causality: &AosCausalityRecord,
        observed_physical_ms: u64,
    ) -> Result<(), UsfError> {
        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        let key = (
            causality.consistency_domain.clone(),
            causality.hlc.hlc_node_id.clone(),
        );
        let prev = state.hlc_watermarks.get(&key).copied();
        validate_p7_hlc_causality_pure(causality, observed_physical_ms, prev)?;
        state.hlc_watermarks.insert(
            key,
            (
                causality.hlc.hlc_physical_ms,
                causality.hlc.hlc_logical_counter,
            ),
        );
        Ok(())
    }

    fn verify_p6_intent_and_outbox(&self, intent: &AosIntentRecord) -> Result<(), UsfError> {
        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;
        let existing = state
            .intent_k_idem_registry
            .get(&intent.k_idem.k_idem_digest)
            .map(String::as_str);
        let min_generation = state
            .fencing_generation_by_resource
            .get(&intent.k_idem.target_resource_id)
            .copied()
            .unwrap_or(1);
        validate_p6_intent_and_outbox_pure(intent, existing, min_generation)?;
        state
            .intent_k_idem_registry
            .entry(intent.k_idem.k_idem_digest.clone())
            .or_insert_with(|| intent.intent_id.clone());
        let next_gen = min_generation.max(intent.generation_epoch());
        state
            .fencing_generation_by_resource
            .insert(intent.k_idem.target_resource_id.clone(), next_gen);
        Ok(())
    }

    fn verify_agi_protocol_envelope(
        &self,
        binding: &AosIdentityBindingRecord,
        causality: &AosCausalityRecord,
        intent: &AosIntentRecord,
        observed_physical_ms: u64,
        freeze_gate: &str,
    ) -> Result<VerifiedAgiProtocolEnvelope, UsfError> {
        // 0. Trava normativa: FREEZE = NOT_AUTHORIZED.
        if freeze_gate != USF_FREEZE_GATE_CODE {
            return Err(UsfError::EpistemicViolation {
                detail: format!(
                    "violação da trava normativa: FREEZE deve permanecer '{USF_FREEZE_GATE_CODE}' (recebido '{freeze_gate}')"
                ),
            });
        }

        let mut state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;

        // 1. P8 (AOS-IDENTITY-BINDING-001)
        let auth_ref = validate_p8_identity_binding_pure(binding, state.revocation_epoch)?;
        let Some(ref scope) = binding.binding_scope else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P8/AOS-IDENTITY-BINDING-001: binding_scope ausente para binding_id '{}' (escopo fechado obrigatório)",
                    binding.binding_id
                ),
            });
        };
        if !scope
            .allowed_target_resources
            .iter()
            .any(|res| res == &intent.k_idem.target_resource_id)
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P8/AOS-IDENTITY-BINDING-001: binding '{}' fora do escopo autorizado para target_resource '{}'",
                    binding.binding_id, intent.k_idem.target_resource_id
                ),
            });
        }

        // 2. P7-HLC (AOS-CAUSALITY-001)
        let hlc_key = (
            causality.consistency_domain.clone(),
            causality.hlc.hlc_node_id.clone(),
        );
        let prev_hlc = state.hlc_watermarks.get(&hlc_key).copied();
        validate_p7_hlc_causality_pure(causality, observed_physical_ms, prev_hlc)?;

        // 3. P6 (AOS-INTENT-001 com generation fencing)
        let existing_intent = state
            .intent_k_idem_registry
            .get(&intent.k_idem.k_idem_digest)
            .map(String::as_str);
        let min_generation = state
            .fencing_generation_by_resource
            .get(&intent.k_idem.target_resource_id)
            .copied()
            .unwrap_or(1);
        validate_p6_intent_and_outbox_pure(intent, existing_intent, min_generation)?;

        // 4. Vinculação cruzada P8 <-> P7-HLC <-> P6 (tudo-ou-nada antes de mutar estado).
        if intent.identity_binding_ref != binding.binding_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P6/P8: intent.identity_binding_ref ('{}') diverge de binding.binding_id ('{}')",
                    intent.identity_binding_ref, binding.binding_id
                ),
            });
        }
        if intent.causality_record_ref != causality.causality_record_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P6/P7-HLC: intent.causality_record_ref ('{}') diverge de causality.causality_record_id ('{}')",
                    intent.causality_record_ref, causality.causality_record_id
                ),
            });
        }
        if intent.auth_decision_ref != auth_ref.auth_decision_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P6/P8: intent.auth_decision_ref ('{}') diverge de authority_token_ref.auth_decision_id ('{}')",
                    intent.auth_decision_ref, auth_ref.auth_decision_id
                ),
            });
        }

        // 5. Commit atômico do watermark HLC, piso de generation fencing e registro K_idem.
        state.hlc_watermarks.insert(
            hlc_key,
            (
                causality.hlc.hlc_physical_ms,
                causality.hlc.hlc_logical_counter,
            ),
        );
        let next_gen = min_generation.max(intent.generation_epoch());
        state
            .fencing_generation_by_resource
            .insert(intent.k_idem.target_resource_id.clone(), next_gen);
        state
            .intent_k_idem_registry
            .entry(intent.k_idem.k_idem_digest.clone())
            .or_insert_with(|| intent.intent_id.clone());

        Ok(VerifiedAgiProtocolEnvelope {
            binding_id: binding.binding_id.clone(),
            canonical_agent_id: binding.canonical_agent_id.clone(),
            auth_decision_id: auth_ref.auth_decision_id.clone(),
            causality_record_id: causality.causality_record_id.clone(),
            consistency_domain: causality.consistency_domain.clone(),
            hlc_physical_ms: causality.hlc.hlc_physical_ms,
            hlc_logical_counter: causality.hlc.hlc_logical_counter,
            intent_id: intent.intent_id.clone(),
            generation_epoch: intent.generation_epoch(),
            k_idem_digest: intent.k_idem.k_idem_digest.clone(),
            outbox_id: intent.outbox_record.outbox_id.clone(),
            effect_intent_ref: intent.effect_ledger_ref.effect_intent_ref.clone(),
            freeze_gate: freeze_gate.to_string(),
        })
    }
}

impl ExecutionBroker {
    /// Pré-validação somente leitura da cadeia `P8 -> P7-HLC -> P6 + FREEZE = NOT_AUTHORIZED`
    /// antes da linearização `AUTHORIZED -> INTENT_DURABLE`, garantindo que falhas de protocolo
    /// não consumam cota de capacidade e falhas de autorização não poluam watermarks HLC/fencing.
    fn validate_agi_protocol_envelope_readonly(
        &self,
        binding: &AosIdentityBindingRecord,
        causality: &AosCausalityRecord,
        intent: &AosIntentRecord,
        observed_physical_ms: u64,
        freeze_gate: &str,
    ) -> Result<(), UsfError> {
        if freeze_gate != USF_FREEZE_GATE_CODE {
            return Err(UsfError::EpistemicViolation {
                detail: format!(
                    "violação da trava normativa: FREEZE deve permanecer '{USF_FREEZE_GATE_CODE}' (recebido '{freeze_gate}')"
                ),
            });
        }

        let state = self
            .auth_state
            .lock()
            .map_err(|_| UsfError::ExecutionFailed {
                detail: "estado de autorização AOS-AUTH-001 corrompido (lock poisoned)".to_string(),
            })?;

        let auth_ref = validate_p8_identity_binding_pure(binding, state.revocation_epoch)?;
        let Some(ref scope) = binding.binding_scope else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P8/AOS-IDENTITY-BINDING-001: binding_scope ausente para binding_id '{}' (escopo fechado obrigatório)",
                    binding.binding_id
                ),
            });
        };
        if !scope
            .allowed_target_resources
            .iter()
            .any(|res| res == &intent.k_idem.target_resource_id)
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P8/AOS-IDENTITY-BINDING-001: binding '{}' fora do escopo autorizado para target_resource '{}'",
                    binding.binding_id, intent.k_idem.target_resource_id
                ),
            });
        }

        let hlc_key = (
            causality.consistency_domain.clone(),
            causality.hlc.hlc_node_id.clone(),
        );
        let prev_hlc = state.hlc_watermarks.get(&hlc_key).copied();
        validate_p7_hlc_causality_pure(causality, observed_physical_ms, prev_hlc)?;

        let existing_intent = state
            .intent_k_idem_registry
            .get(&intent.k_idem.k_idem_digest)
            .map(String::as_str);
        let min_generation = state
            .fencing_generation_by_resource
            .get(&intent.k_idem.target_resource_id)
            .copied()
            .unwrap_or(1);
        validate_p6_intent_and_outbox_pure(intent, existing_intent, min_generation)?;

        if intent.identity_binding_ref != binding.binding_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P6/P8: intent.identity_binding_ref ('{}') diverge de binding.binding_id ('{}')",
                    intent.identity_binding_ref, binding.binding_id
                ),
            });
        }
        if intent.causality_record_ref != causality.causality_record_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P6/P7-HLC: intent.causality_record_ref ('{}') diverge de causality.causality_record_id ('{}')",
                    intent.causality_record_ref, causality.causality_record_id
                ),
            });
        }
        if intent.auth_decision_ref != auth_ref.auth_decision_id {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "P6/P8: intent.auth_decision_ref ('{}') diverge de authority_token_ref.auth_decision_id ('{}')",
                    intent.auth_decision_ref, auth_ref.auth_decision_id
                ),
            });
        }
        Ok(())
    }
}

/// Ponto de entrada de runtime de componente que bloqueia *fail-closed* qualquer tentativa
/// de execução direta sem `EC` autenticado pelo `ExecutionBroker` (`USF-I04`).
pub fn invoke_component_guarded<F>(
    broker: &mut ExecutionBroker,
    ec: Option<&ExecutionContract>,
    lifecycle: &LifecycleRecord,
    event: &EventEnvelope,
    executor: F,
) -> Result<ExecutionOutcome, UsfError>
where
    F: FnOnce() -> Result<Vec<u8>, UsfError>,
{
    let Some(contract) = ec else {
        return Err(UsfError::BrokerRequired {
            detail: "execução direta de componente sem EC emitido pelo ExecutionBroker é proibida (USF-I04)"
                .to_string(),
        });
    };
    broker.execute(contract, lifecycle, event, executor)
}

fn map_ledger_error(err: EffectLedgerError) -> UsfError {
    match err {
        EffectLedgerError::IdempotencyConflict {
            idempotency_key,
            expected_digest,
            actual_digest,
        } => UsfError::IdempotencyConflict {
            key: idempotency_key,
            expected_digest,
            actual_digest,
        },
        other => UsfError::ExecutionFailed {
            detail: other.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use arkhe_os_wormgraph::{
        DurableIntentConfirmation, EffectChainSummary, EffectIntentRecord, EffectLedgerError,
        EffectLedgerPort, EffectTransitionRecord, IdempotencyRecordSnapshot, SignedOutcomeReport,
    };

    use super::*;
    use crate::contracts::{NetworkEgress, ResourceBudget, SCHEMA_EVENT_V1};
    use crate::governance::{PolicyEngine, PolicyRequest, PolicyRule};
    use crate::labs::Lab06ExprCompiler;

    #[derive(Debug)]
    struct UnconfirmedFsyncLedger;

    impl EffectLedgerPort for UnconfirmedFsyncLedger {
        fn persist_intent_durable(
            &self,
            intent: &EffectIntentRecord,
        ) -> Result<DurableIntentConfirmation, EffectLedgerError> {
            Ok(DurableIntentConfirmation {
                effect_id: intent.effect_id.clone(),
                record_digest: intent.record_digest,
                fsync_confirmed: false,
            })
        }

        fn append_transition(
            &self,
            transition: &EffectTransitionRecord,
        ) -> Result<[u8; 32], EffectLedgerError> {
            Err(EffectLedgerError::IntentNotDurable {
                effect_id: transition.effect_id.clone(),
                detail: "sem fsync".to_string(),
            })
        }

        fn commit_verified_outcome(
            &self,
            report: &SignedOutcomeReport,
            _actor_id: &str,
        ) -> Result<EffectTransitionRecord, EffectLedgerError> {
            Err(EffectLedgerError::IntentNotDurable {
                effect_id: report.effect_id.clone(),
                detail: "sem fsync".to_string(),
            })
        }

        fn is_intent_durable(&self, _effect_id: &str) -> Result<bool, EffectLedgerError> {
            Ok(false)
        }

        fn lookup_idempotency(
            &self,
            _idempotency_key: &str,
        ) -> Result<Option<IdempotencyRecordSnapshot>, EffectLedgerError> {
            Ok(None)
        }

        fn store_completed_output(
            &self,
            effect_id: &str,
            _output_digest: &str,
            _output_bytes: &[u8],
        ) -> Result<(), EffectLedgerError> {
            Err(EffectLedgerError::IntentNotDurable {
                effect_id: effect_id.to_string(),
                detail: "sem fsync".to_string(),
            })
        }

        fn verify_effect_chain(
            &self,
            effect_id: &str,
        ) -> Result<EffectChainSummary, EffectLedgerError> {
            Err(EffectLedgerError::IntentNotDurable {
                effect_id: effect_id.to_string(),
                detail: "sem fsync".to_string(),
            })
        }

        fn get_effect_history(
            &self,
            _effect_id: &str,
        ) -> Result<Option<(EffectIntentRecord, Vec<EffectTransitionRecord>)>, EffectLedgerError>
        {
            Ok(None)
        }
    }

    fn sample_fixture() -> (
        UniversalComponentContract,
        LifecycleRecord,
        PolicyEngine,
        PolicyDecision,
        ResourceBudget,
    ) {
        let art = sha256_digest(b"comp.aos.effect.test");
        let ucc = Lab06ExprCompiler::ucc(art.clone());
        let lc = LifecycleRecord::new(&ucc.component_id, &art);
        let mut policy = PolicyEngine::new();
        policy.add_rule(PolicyRule {
            identity: "runner".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            max_scope: ExecutionScope::Lab,
            allowed_permissions: BTreeSet::from(["artifact.write".to_string()]),
            allowed_ports: BTreeSet::from(["bytecode_out".to_string()]),
        });
        let decision = policy
            .evaluate(&PolicyRequest {
                identity: "runner".to_string(),
                lab_id: "LAB-06".to_string(),
                trust_zone: TrustZone::Z2,
                requested_permissions: vec!["artifact.write".to_string()],
                target_ports: vec!["bytecode_out".to_string()],
                scope: ExecutionScope::Lab,
            })
            .expect("decisão de política válida");
        let budget = ResourceBudget {
            cpu_millicores: 200,
            memory_mib: 64,
            disk_mib: 16,
            network_egress: NetworkEgress::Deny,
        };
        (ucc, lc, policy, decision, budget)
    }

    #[test]
    fn broker_blocks_executor_when_durable_intent_fsync_fails() {
        let (ucc, lc, policy, decision, budget) = sample_fixture();
        let mut broker = ExecutionBroker::with_effect_ledger(
            "broker-fail-closed",
            "secret-fail-closed",
            Arc::new(UnconfirmedFsyncLedger),
        );
        let ec = broker
            .issue_execution_contract(
                &ucc,
                &lc,
                &policy,
                &decision,
                TrustZone::Z2,
                "idem-broker-fsync-fail-01",
                budget,
                500,
            )
            .unwrap();
        let event = EventEnvelope {
            schema_version: SCHEMA_EVENT_V1.to_string(),
            event_id: "evt-broker-fsync-fail-01".to_string(),
            idempotency_key: "idem-broker-fsync-fail-01".to_string(),
            sequence_no: 1,
            causation_id: "cause-1".to_string(),
            producer_identity: "producer.test".to_string(),
            occurred_at_utc: "2026-12-29T00:00:00Z".to_string(),
            payload_digest: sha256_digest(b"payload-1"),
        };

        let invocations = Arc::new(AtomicUsize::new(0));
        let inv_ref = Arc::clone(&invocations);
        let err = broker
            .execute(&ec, &lc, &event, move || {
                inv_ref.fetch_add(1, Ordering::SeqCst);
                Ok(b"must-never-run".to_vec())
            })
            .expect_err("sem fsync em INTENT_DURABLE o executor não pode rodar");
        assert!(matches!(err, UsfError::ExecutionFailed { .. }));
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn broker_persists_hash_chained_effect_and_replays_from_durable_wal() {
        let (ucc, lc, policy, decision, budget) = sample_fixture();
        let dir = TempDir::new().unwrap();
        let ledger = Arc::new(WormgraphEffectLedger::open(WalConfig::new(dir.path())).unwrap());

        let mut broker =
            ExecutionBroker::with_effect_ledger("broker-durable", "secret-durable", ledger.clone());
        let ec = broker
            .issue_execution_contract(
                &ucc,
                &lc,
                &policy,
                &decision,
                TrustZone::Z2,
                "idem-broker-durable-01",
                budget,
                500,
            )
            .unwrap();
        let payload_digest = sha256_digest(b"durable-payload");
        let ev1 = EventEnvelope {
            schema_version: SCHEMA_EVENT_V1.to_string(),
            event_id: "evt-broker-durable-01".to_string(),
            idempotency_key: "idem-broker-durable-01".to_string(),
            sequence_no: 1,
            causation_id: "cause-durable".to_string(),
            producer_identity: "producer.durable".to_string(),
            occurred_at_utc: "2026-12-29T00:00:00Z".to_string(),
            payload_digest: payload_digest.clone(),
        };

        let out1 = broker
            .execute(&ec, &lc, &ev1, || Ok(b"durable-result".to_vec()))
            .expect("primeira execução durável deve suceder");
        assert!(!out1.replayed_from_idempotency);
        assert_eq!(out1.output_bytes, b"durable-result");

        // Verifica cadeia completa no ledger durável (INTENT_DURABLE -> DISPATCHING -> ACKNOWLEDGED -> OUTCOME_PENDING -> COMPLETED).
        let snap = ledger
            .lookup_idempotency("idem-broker-durable-01")
            .unwrap()
            .expect("registro durável presente");
        assert_eq!(snap.current_state, EffectState::Completed);
        let summary = ledger.verify_effect_chain(&snap.effect_id).unwrap();
        assert_eq!(summary.head_sequence_no, 5);
        assert_eq!(summary.transition_count, 4);

        // Segunda instância do broker sobre o mesmo ledger em disco faz replay sem reexecutar.
        let mut broker2 =
            ExecutionBroker::with_effect_ledger("broker-durable", "secret-durable", ledger);
        let invocations = Arc::new(AtomicUsize::new(0));
        let inv_ref = Arc::clone(&invocations);
        let ev2 = EventEnvelope {
            event_id: "evt-broker-durable-02".to_string(),
            sequence_no: 2,
            ..ev1
        };
        let out2 = broker2
            .execute(&ec, &lc, &ev2, move || {
                inv_ref.fetch_add(1, Ordering::SeqCst);
                Ok(b"should-not-execute".to_vec())
            })
            .expect("replay a partir do ledger durável deve suceder");
        assert!(out2.replayed_from_idempotency);
        assert_eq!(out2.output_bytes, b"durable-result");
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
    }
}
