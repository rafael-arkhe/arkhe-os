//! `Policy Engine` (`T`) e `Execution Broker` (`F3`).
//!
//! Enforça:
//! - `USF-I03`: `UCC.requested_permissions` nunca concede privilégio por si só.
//! - `USF-I04`: `ExecutionBroker` é o único emissor autorizado de `EC` autenticado.
//! - `USF-I10`: bloqueio explícito de `LAB-10` em escopo `PRODUCTION`.
//! - `USF-I15` / `TH-12`: submissões de `Settings` (`P7`) operam apenas como `Intent`
//!   avaliada pelo `PolicyEngine`.
//! - Orçamento de recursos por `TrustZone` (`Z0..Z6`) e idempotência `ERR_IDEMPOTENCY_CONFLICT`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};

use crate::canonical::canonical_struct_digest;
use crate::contracts::{
    is_valid_lab_id, is_valid_sha256_digest, parse_utc_timestamp, ExecutionScope, FhsAccessOp,
    FhsAccessRequest, FhsMountPolicy, FilesystemPolicyDecision, FsAccessMode, FsDecisionVerdict,
    FsOperation, NetworkEgress, PolicyRevocationNotice, ResourceBudget, SecurityBaselineProfile,
    SecurityBaselineVerdict, SecurityControlAttestation, SecurityControlId, SecurityControlState,
    SecurityControlVerdict, SecurityException, TrustZone, UsfError, SCHEMA_FS_POLICY_DECISION_V1,
    SCHEMA_FS_POLICY_REVOCATION_V1, SCHEMA_SEC_BASELINE_VERDICT_V1, SCHEMA_SEC_EXCEPTION_V1,
};
use crate::econ_isolation::{
    build_economic_isolation_report, EconIsolationError, EconomicIsolationGate,
    EconomicIsolationReceipt, EconomicIsolationReport, EconomicPayload,
    StrictEconomicIsolationGate, ECON_VOTE_WEIGHT_INVARIANT,
};
use crate::security_baseline_eval::evaluate_single_control;

pub use crate::contracts::SCHEMA_POLICY_DECISION_V1;
pub use crate::execution_broker::{
    compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
    invoke_component_guarded, sign_approval_reference, AosAuthContract, AosAuthDecision,
    AosAuthVerdict, AosDispatchRequest, ApprovalReference, ArkheCapability, CapabilityLease,
    DecisionSignature, DeterministicClock, ExecutionBroker, ExecutionClock, ExecutionOutcome,
    IntentDurableReservation, MonotonicSystemClock, ProcessStartIdentity,
    AOS_AUTH_001_APPROVAL_DOMAIN, AOS_AUTH_001_ARGS_DOMAIN, AOS_AUTH_001_CANONICALIZATION_PROFILE,
    AOS_AUTH_001_DECISION_DOMAIN, AOS_AUTH_001_DELEGATION_DOMAIN, AOS_AUTH_001_EC_DOMAIN,
    AOS_AUTH_001_EPISTEMIC_STATUS, AOS_AUTH_001_INTENT_TRANSITION, AOS_AUTH_001_VERSION,
};

fn deserialize_policy_decision_schema_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let version = String::deserialize(deserializer)?;
    if version != SCHEMA_POLICY_DECISION_V1 {
        return Err(serde::de::Error::custom(format!(
            "PolicyDecision.schema_version esperado '{SCHEMA_POLICY_DECISION_V1}', recebido '{version}'"
        )));
    }
    Ok(version)
}

/// Veredito de decisão do `PolicyEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyVerdict {
    Allow,
    Deny,
}

/// Solicitação de avaliação ao `PolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    pub identity: String,
    pub lab_id: String,
    pub trust_zone: TrustZone,
    pub requested_permissions: Vec<String>,
    pub target_ports: Vec<String>,
    pub scope: ExecutionScope,
}

/// Decisão emitida pelo `PolicyEngine` com digest verificável (`usf.contract.policy-decision.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecision {
    #[serde(deserialize_with = "deserialize_policy_decision_schema_version")]
    pub schema_version: String,
    pub decision_id: String,
    pub identity: String,
    pub lab_id: String,
    pub trust_zone: TrustZone,
    pub scope: ExecutionScope,
    pub verdict: PolicyVerdict,
    pub granted_permissions: Vec<String>,
    pub reason: String,
    pub decision_digest: String,
}

impl PolicyDecision {
    /// Valida *fail-closed* o schema fechado de `PolicyDecision` (`usf.contract.policy-decision.v1`).
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_POLICY_DECISION_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "PolicyDecision.schema_version esperado '{SCHEMA_POLICY_DECISION_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.decision_id.trim().is_empty()
            || self.identity.trim().is_empty()
            || self.reason.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "PolicyDecision.decision_id, identity e reason são obrigatórios"
                    .to_string(),
            });
        }
        if !is_valid_lab_id(&self.lab_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("PolicyDecision.lab_id inválido: '{}'", self.lab_id),
            });
        }
        if !is_valid_sha256_digest(&self.decision_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "PolicyDecision.decision_digest inválido: '{}'",
                    self.decision_digest
                ),
            });
        }
        Ok(())
    }
}

/// Submissão de `Settings` (`P7`) tratada exclusivamente como `Intent` (`USF-I15` / `TH-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsIntent {
    pub actor_identity: String,
    pub setting_key: String,
    pub new_value: String,
    pub trust_zone: TrustZone,
    pub scope: ExecutionScope,
}

/// Regra explícita de permissão no `PolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub identity: String,
    pub lab_id: String,
    pub trust_zone: TrustZone,
    pub max_scope: ExecutionScope,
    pub allowed_permissions: BTreeSet<String>,
    pub allowed_ports: BTreeSet<String>,
}

/// Motor mínimo de políticas (`T`, *fail-closed* por padrão).
#[derive(Debug, Default)]
pub struct PolicyEngine {
    rules: Vec<PolicyRule>,
    settings_state: BTreeMap<String, String>,
    counter: u64,
    disconnected: bool,
    fs_decision_counter: u64,
    fs_revocation_counter: u64,
    revoked_fs_decisions: BTreeSet<String>,
    exception_counter: u64,
    issued_security_exceptions: BTreeMap<String, String>,
}

/// Identificador canônico do `PolicyEngine` (`T`) em exceções formais `SecurityException`.
pub const POLICY_ENGINE_ISSUER_ID: &str = "usf.policy-engine.t";

/// Verifica se uma chave de `SettingsIntent` (`P7`) tenta aprovar ou sobrepor diretamente
/// um controle de hardening do baseline `USF-SEC-HARDENING-BASELINE-v0.1` (`USF-SEC-I02`).
fn is_security_baseline_direct_override_key(setting_key: &str) -> bool {
    let lower = setting_key.trim().to_ascii_lowercase();
    lower.starts_with("security.baseline")
        || lower.starts_with("sec.")
        || lower.contains("sec-boot-001")
        || lower.contains("sec-fw-001")
        || lower.contains("sec-boot-002")
        || lower.contains("sec_boot_001")
        || lower.contains("sec_fw_001")
        || lower.contains("sec_boot_002")
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra uma regra explícita de concessão. Sem regra correspondente, o padrão é `DENY`.
    pub fn add_rule(&mut self, rule: PolicyRule) {
        self.rules.push(rule);
    }

    /// Define o estado de conectividade do `PolicyEngine` (`USF-FND-003`).
    /// Quando desconectado (`false`), toda emissão ou verificação falha em modo *fail-closed*.
    pub fn set_connected(&mut self, connected: bool) {
        self.disconnected = !connected;
    }

    /// Retorna `true` se o `PolicyEngine` está conectado e operacional.
    pub fn is_connected(&self) -> bool {
        !self.disconnected
    }

    /// Emite uma `FilesystemPolicyDecision` canônica (`USF-FND-003`) em modo *fail-closed*.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_fs_policy_decision(
        &mut self,
        policy_id: impl Into<String>,
        policy_version: impl Into<String>,
        principal_id: impl Into<String>,
        project_id: impl Into<String>,
        execution_id: impl Into<String>,
        object_id: impl Into<String>,
        operation: FsOperation,
        access_mode: FsAccessMode,
        resource_scope: impl Into<String>,
        trust_zone: TrustZone,
        execution_isolation_profile_id: impl Into<String>,
        verdict: FsDecisionVerdict,
        expires_at_utc: impl Into<String>,
        nonce: impl Into<String>,
    ) -> Result<FilesystemPolicyDecision, UsfError> {
        if !self.is_connected() {
            return Err(UsfError::PolicyDenied {
                detail: "PolicyEngine desconectado: emissão de FilesystemPolicyDecision bloqueada fail-closed (FS-I01 / FS-I14)"
                    .to_string(),
            });
        }
        self.fs_decision_counter += 1;
        let policy_decision_id = format!("fspd-{:06}", self.fs_decision_counter);
        let mut decision = FilesystemPolicyDecision {
            schema_version: SCHEMA_FS_POLICY_DECISION_V1.to_string(),
            policy_decision_id,
            policy_id: policy_id.into(),
            policy_version: policy_version.into(),
            principal_id: principal_id.into(),
            project_id: project_id.into(),
            execution_id: execution_id.into(),
            object_id: object_id.into(),
            operation,
            access_mode,
            resource_scope: resource_scope.into(),
            trust_zone,
            execution_isolation_profile_id: execution_isolation_profile_id.into(),
            verdict,
            expires_at_utc: expires_at_utc.into(),
            nonce: nonce.into(),
            decision_digest: String::new(),
        };
        decision.decision_digest = decision.compute_digest()?;
        decision.validate()?;
        Ok(decision)
    }

    /// Verifica `FilesystemPolicyDecision` em modo *fail-closed* (conectividade, schema,
    /// digest canônico, ausência de revogação e veredito `ALLOW`).
    pub fn verify_fs_policy_decision(
        &self,
        decision: &FilesystemPolicyDecision,
    ) -> Result<(), UsfError> {
        if !self.is_connected() {
            return Err(UsfError::PolicyDenied {
                detail: "PolicyEngine desconectado: verificação de FilesystemPolicyDecision rejeitada fail-closed (FS-I01 / FS-I14)"
                    .to_string(),
            });
        }
        decision.validate()?;
        if self
            .revoked_fs_decisions
            .contains(&decision.policy_decision_id)
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "FilesystemPolicyDecision '{}' foi revogada pelo PolicyEngine",
                    decision.policy_decision_id
                ),
            });
        }
        if decision.verdict != FsDecisionVerdict::Allow {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "FilesystemPolicyDecision '{}' não autoriza execução: verdict = {:?}",
                    decision.policy_decision_id, decision.verdict
                ),
            });
        }
        Ok(())
    }

    /// Emite um `PolicyRevocationNotice` canônico e marca a decisão alvo como revogada.
    pub fn issue_fs_revocation_notice(
        &mut self,
        target_policy_decision_id: Option<String>,
        execution_id: impl Into<String>,
        project_id: impl Into<String>,
        reason: impl Into<String>,
        issued_at_utc: impl Into<String>,
    ) -> Result<PolicyRevocationNotice, UsfError> {
        if !self.is_connected() {
            return Err(UsfError::PolicyDenied {
                detail: "PolicyEngine desconectado: emissão de PolicyRevocationNotice bloqueada fail-closed"
                    .to_string(),
            });
        }
        self.fs_revocation_counter += 1;
        let revocation_id = format!("fsrev-{:06}", self.fs_revocation_counter);
        let mut notice = PolicyRevocationNotice {
            schema_version: SCHEMA_FS_POLICY_REVOCATION_V1.to_string(),
            revocation_id,
            target_policy_decision_id: target_policy_decision_id.clone(),
            execution_id: execution_id.into(),
            project_id: project_id.into(),
            reason: reason.into(),
            issued_at_utc: issued_at_utc.into(),
            revocation_digest: String::new(),
        };
        notice.revocation_digest = notice.compute_digest()?;
        notice.validate()?;
        if let Some(target_id) = target_policy_decision_id {
            self.revoked_fs_decisions.insert(target_id);
        }
        Ok(notice)
    }

    /// Verifica um `PolicyRevocationNotice` em modo *fail-closed*.
    pub fn verify_fs_revocation_notice(
        &self,
        notice: &PolicyRevocationNotice,
    ) -> Result<(), UsfError> {
        if !self.is_connected() {
            return Err(UsfError::PolicyDenied {
                detail: "PolicyEngine desconectado: verificação de PolicyRevocationNotice rejeitada fail-closed"
                    .to_string(),
            });
        }
        notice.validate()
    }

    /// Avalia `(identity, trust_zone, requested_permissions, target_ports, scope)` e emite
    /// `PolicyDecision` com digest verificável.
    pub fn evaluate(&mut self, req: &PolicyRequest) -> Result<PolicyDecision, UsfError> {
        self.counter += 1;
        let decision_id = format!("pd-{:06}", self.counter);

        // Bloqueio explícito LAB-10 em PRODUCTION (USF-I10)
        if req.lab_id == "LAB-10" && req.scope == ExecutionScope::Production {
            return self.finalize_decision(
                decision_id,
                req,
                PolicyVerdict::Deny,
                Vec::new(),
                "LAB-10 é estritamente bloqueado em escopo PRODUCTION (USF-I10)".to_string(),
            );
        }

        // Procura regra explícita aplicável (UCC.requested_permissions nunca concede por si só — USF-I03)
        let matching_rule = self.rules.iter().find(|r| {
            r.identity == req.identity
                && r.lab_id == req.lab_id
                && r.trust_zone == req.trust_zone
                && scope_rank(req.scope) <= scope_rank(r.max_scope)
        });

        let Some(rule) = matching_rule else {
            return self.finalize_decision(
                decision_id,
                req,
                PolicyVerdict::Deny,
                Vec::new(),
                format!(
                    "nenhuma regra explícita autoriza '{}' em '{}' ({:?}/{:?}) (USF-I03)",
                    req.identity, req.lab_id, req.trust_zone, req.scope
                ),
            );
        };

        for perm in &req.requested_permissions {
            if !rule.allowed_permissions.contains(perm) {
                return self.finalize_decision(
                    decision_id,
                    req,
                    PolicyVerdict::Deny,
                    Vec::new(),
                    format!("permissão '{perm}' não concedida pela política (USF-I03)"),
                );
            }
        }

        for port in &req.target_ports {
            if !rule.allowed_ports.contains(port) {
                return self.finalize_decision(
                    decision_id,
                    req,
                    PolicyVerdict::Deny,
                    Vec::new(),
                    format!("porta '{port}' não autorizada pela política"),
                );
            }
        }

        self.finalize_decision(
            decision_id,
            req,
            PolicyVerdict::Allow,
            req.requested_permissions.clone(),
            "autorizado por regra explícita do Policy Engine".to_string(),
        )
    }

    /// Verifica o schema fechado e a integridade criptográfica do digest de uma `PolicyDecision`.
    pub fn verify_decision(&self, decision: &PolicyDecision) -> Result<(), UsfError> {
        decision.validate()?;
        let recomputed = compute_decision_digest(decision)?;
        if recomputed != decision.decision_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "PolicyDecision '{}' possui decision_digest inválido ou forjado",
                    decision.decision_id
                ),
            });
        }
        if decision.lab_id == "LAB-10" && decision.scope == ExecutionScope::Production {
            return Err(UsfError::Lab10ProductionDenied {
                detail: "LAB-10 não pode ser executado em escopo PRODUCTION (USF-I10)".to_string(),
            });
        }
        if decision.verdict != PolicyVerdict::Allow {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "PolicyDecision '{}' retornou DENY: {}",
                    decision.decision_id, decision.reason
                ),
            });
        }
        Ok(())
    }

    /// Avalia uma intenção de mudança de `Settings` (`P7`) via `PolicyEngine` (`USF-I15` / `TH-12`).
    ///
    /// Tentativas de `SettingsIntent` (`P7`) aprovar ou sobrepor diretamente controles do
    /// baseline `USF-SEC-HARDENING-BASELINE-v0.1` são rejeitadas *fail-closed* com `PolicyDenied`
    /// (`USF-SEC-I02`).
    pub fn submit_settings_intent(
        &mut self,
        intent: &SettingsIntent,
    ) -> Result<PolicyDecision, UsfError> {
        if is_security_baseline_direct_override_key(&intent.setting_key) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "SettingsIntent (P7) não pode aprovar ou sobrepor diretamente o controle de segurança '{}' sem avaliação do PolicyEngine (T) (USF-SEC-I02)",
                    intent.setting_key
                ),
            });
        }
        let req = PolicyRequest {
            identity: intent.actor_identity.clone(),
            lab_id: "LAB-01".to_string(),
            trust_zone: intent.trust_zone,
            requested_permissions: vec![format!("settings.write:{}", intent.setting_key)],
            target_ports: Vec::new(),
            scope: intent.scope,
        };
        self.evaluate(&req)
    }

    /// Aplica mutação de `Settings` (`P7`) somente se acompanhada de `PolicyDecision == ALLOW`
    /// válida e verificada (`USF-I15` / `TH-12`). Mutação direta sem decisão retorna `DENY`.
    pub fn apply_settings_intent(
        &mut self,
        intent: &SettingsIntent,
        decision: Option<&PolicyDecision>,
    ) -> Result<(), UsfError> {
        if is_security_baseline_direct_override_key(&intent.setting_key) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "aprovação direta via SettingsIntent (P7) para '{}' é estritamente proibida (USF-SEC-I02)",
                    intent.setting_key
                ),
            });
        }
        let Some(dec) = decision else {
            return Err(UsfError::PolicyDenied {
                detail: "mutação direta de Settings sem PolicyDecision ALLOW é proibida (USF-I15 / TH-12)"
                    .to_string(),
            });
        };
        self.verify_decision(dec)?;
        let required_perm = format!("settings.write:{}", intent.setting_key);
        if dec.identity != intent.actor_identity
            || !dec.granted_permissions.contains(&required_perm)
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "PolicyDecision '{}' não cobre a permissão '{required_perm}' para '{}'",
                    dec.decision_id, intent.actor_identity
                ),
            });
        }
        self.settings_state
            .insert(intent.setting_key.clone(), intent.new_value.clone());
        Ok(())
    }

    /// Consulta o valor atual de uma configuração em `Settings`.
    pub fn get_setting(&self, key: &str) -> Option<&str> {
        self.settings_state.get(key).map(String::as_str)
    }

    /// Autoriza uma solicitação de acesso FHS sob `FhsMountPolicy` em modo *fail-closed*.
    ///
    /// Escritas em `/etc/<setting_key>` são estritamente bloqueadas salvo quando acompanhadas
    /// de um par `(&SettingsIntent, &PolicyDecision)` criptograficamente verificado por este
    /// `PolicyEngine` com veredito `ALLOW`, identidade compatível, `TrustZone` idêntica e
    /// permissão `settings.write:<setting_key>`.
    pub fn authorize_fhs_access(
        &self,
        policy: &FhsMountPolicy,
        req: &FhsAccessRequest,
        approved_settings: Option<(&SettingsIntent, &PolicyDecision)>,
    ) -> Result<(), UsfError> {
        let is_etc_write = req.operation == FhsAccessOp::Write
            && (req.path == "/etc" || req.path.starts_with("/etc/"));

        if is_etc_write {
            let Some((intent, decision)) = approved_settings else {
                return policy.check_access(req, false);
            };
            if intent.setting_key.trim().is_empty()
                || intent.setting_key.starts_with('/')
                || intent.setting_key.contains("..")
                || intent.setting_key.contains('\\')
                || intent.setting_key.contains('\0')
            {
                return Err(UsfError::FhsMountDenied {
                    path: req.path.clone(),
                    operation: req.operation,
                    detail: format!(
                        "SettingsIntent.setting_key inválido para mutação em /etc: '{}'",
                        intent.setting_key
                    ),
                });
            }
            self.verify_decision(decision)
                .map_err(|err| UsfError::FhsMountDenied {
                    path: req.path.clone(),
                    operation: req.operation,
                    detail: format!("PolicyDecision inválida para escrita em /etc: {err}"),
                })?;
            let required_perm = format!("settings.write:{}", intent.setting_key);
            if decision.identity != intent.actor_identity
                || decision.trust_zone != req.caller_zone
                || intent.trust_zone != req.caller_zone
                || !decision.granted_permissions.contains(&required_perm)
            {
                return Err(UsfError::FhsMountDenied {
                    path: req.path.clone(),
                    operation: req.operation,
                    detail: format!(
                        "PolicyDecision '{}' não autoriza '{required_perm}' na zona {:?}",
                        decision.decision_id, req.caller_zone
                    ),
                });
            }
            let expected_path = format!("/etc/{}", intent.setting_key);
            if req.path != expected_path {
                return Err(UsfError::FhsMountDenied {
                    path: req.path.clone(),
                    operation: req.operation,
                    detail: format!(
                        "caminho '{}' diverge do alvo aprovado pelo SettingsIntent ('{expected_path}')",
                        req.path
                    ),
                });
            }
            return policy.check_access(req, true);
        }

        policy.check_access(req, false)
    }

    /// Emite e registra uma `SecurityException` formal pelo `PolicyEngine` (`T`) para um
    /// controle específico, com prazo limitado e controles compensatórios obrigatórios (`USF-SEC-I06`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_security_exception(
        &mut self,
        profile: &SecurityBaselineProfile,
        control_id: SecurityControlId,
        issued_at_utc: impl Into<String>,
        expires_at_utc: impl Into<String>,
        compensating_controls: Vec<String>,
        justification: impl Into<String>,
    ) -> Result<SecurityException, UsfError> {
        profile.validate()?;
        self.exception_counter += 1;
        let exception_id = format!("sec-exc-{:06}", self.exception_counter);
        let mut exception = SecurityException {
            schema_version: SCHEMA_SEC_EXCEPTION_V1.to_string(),
            exception_id: exception_id.clone(),
            control_id,
            device_id: profile.device_id.clone(),
            baseline_profile_digest: profile.profile_digest.clone(),
            issued_by_policy_engine: POLICY_ENGINE_ISSUER_ID.to_string(),
            issued_at_utc: issued_at_utc.into(),
            expires_at_utc: expires_at_utc.into(),
            compensating_controls,
            justification: justification.into(),
            exception_digest: String::new(),
        };
        exception.exception_digest = exception.compute_digest()?;
        exception.validate()?;
        self.issued_security_exceptions
            .insert(exception_id, exception.exception_digest.clone());
        Ok(exception)
    }

    /// Verifica se uma `SecurityException` foi emitida por este `PolicyEngine` (`T`),
    /// possui integridade válida, corresponde ao perfil/dispositivo e ainda está vigente em `now_utc`.
    pub fn verify_security_exception(
        &self,
        exception: &SecurityException,
        profile: &SecurityBaselineProfile,
        now_utc: &str,
    ) -> Result<(), UsfError> {
        exception.validate()?;
        let Some(registered_digest) = self.issued_security_exceptions.get(&exception.exception_id)
        else {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "SecurityException '{}' não foi emitida/aprovada por este PolicyEngine (T) (USF-SEC-I06)",
                    exception.exception_id
                ),
            });
        };
        if registered_digest != &exception.exception_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "SecurityException '{}' possui digest divergente do registro de T (USF-SEC-I06)",
                    exception.exception_id
                ),
            });
        }
        if exception.device_id != profile.device_id
            || exception.baseline_profile_digest != profile.profile_digest
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "SecurityException '{}' diverge do device_id ou baseline_profile_digest ativo (USF-SEC-I09)",
                    exception.exception_id
                ),
            });
        }
        let now = parse_utc_timestamp(now_utc)?;
        let expires = parse_utc_timestamp(&exception.expires_at_utc)?;
        if expires <= now {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "SecurityException '{}' expirada em {} (now={now_utc}) (USF-SEC-I06)",
                    exception.exception_id, exception.expires_at_utc
                ),
            });
        }
        Ok(())
    }

    /// Avalia de forma determinística e *fail-closed* o baseline normativo
    /// `USF-SEC-HARDENING-BASELINE-v0.1` (`SEC-BOOT-001`, `SEC-FW-001`, `SEC-BOOT-002`).
    ///
    /// Enforça:
    /// - `USF-SEC-I01`: `BaselinePass == ControlPass(SEC-BOOT-001) && ControlPass(SEC-FW-001) && ControlPass(SEC-BOOT-002)`.
    /// - `USF-SEC-I02`: bloqueio *fail-closed* (`PolicyDenied`) em auto-atestação (`attestor_id == subject_id` ou `attestor_id == broker_id`).
    /// - `USF-SEC-I03`: evidência expirada (`expires_at_utc <= now_utc`) decai para `NotVerified` e reprova.
    /// - `USF-SEC-I04` / `USF-SEC-I05`: regras estruturais por controle.
    /// - `USF-SEC-I06`: exceção formal emitida por `T` com controles compensatórios e prazo ativo.
    /// - `USF-SEC-I09`: divergência em `baseline_profile_digest` ou `device_id` reprova *fail-closed*.
    pub fn evaluate_security_baseline(
        &self,
        profile: &SecurityBaselineProfile,
        attestations: &[SecurityControlAttestation],
        exceptions: &[SecurityException],
        broker_id: Option<&str>,
        now_utc: &str,
    ) -> Result<SecurityBaselineVerdict, UsfError> {
        profile.validate()?;
        let now_ts = parse_utc_timestamp(now_utc)?;

        let mut att_by_control: BTreeMap<SecurityControlId, &SecurityControlAttestation> =
            BTreeMap::new();
        for att in attestations {
            // Anti-auto-atestação (USF-SEC-I02) antes de qualquer avaliação de estado.
            if att.attestor_id == att.subject_id {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "auto-atestação bloqueada fail-closed para '{}': attestor_id == subject_id ('{}') (USF-SEC-I02)",
                        att.control_id.as_str(),
                        att.attestor_id
                    ),
                });
            }
            if let Some(bid) = broker_id {
                if att.attestor_id == bid {
                    return Err(UsfError::PolicyDenied {
                        detail: format!(
                            "auto-atestação bloqueada fail-closed para '{}': attestor_id == broker_id ('{}') (USF-SEC-I02)",
                            att.control_id.as_str(),
                            att.attestor_id
                        ),
                    });
                }
            }
            att.validate()?;
            if att_by_control.insert(att.control_id, att).is_some() {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "atestação duplicada rejeitada fail-closed para '{}'",
                        att.control_id.as_str()
                    ),
                });
            }
        }

        let mut controls_verdict: BTreeMap<SecurityControlId, SecurityControlVerdict> =
            BTreeMap::new();
        let mut first_failure: Option<(String, String)> = None;

        for control_id in SecurityControlId::ALL {
            let active_exception = exceptions
                .iter()
                .filter(|exc| exc.control_id == control_id)
                .find(|exc| {
                    self.verify_security_exception(exc, profile, now_utc)
                        .is_ok()
                });

            let has_rejected_exception = exceptions.iter().any(|exc| exc.control_id == control_id)
                && active_exception.is_none();

            let verdict = match att_by_control.get(&control_id).copied() {
                None => {
                    if let Some(exc) = active_exception {
                        SecurityControlVerdict {
                            control_id,
                            effective_state: SecurityControlState::Exempted,
                            passed: true,
                            error_code: None,
                            detail: format!(
                                "controle '{}' isento via SecurityException '{}' válida até {} (USF-SEC-I06)",
                                control_id.as_str(),
                                exc.exception_id,
                                exc.expires_at_utc
                            ),
                        }
                    } else if has_rejected_exception {
                        SecurityControlVerdict {
                            control_id,
                            effective_state: SecurityControlState::NotVerified,
                            passed: false,
                            error_code: Some("USF_SEC_EXCEPTION_INVALID_OR_EXPIRED".to_string()),
                            detail: format!(
                                "SecurityException para '{}' expirada, inválida ou não aprovada por T (USF-SEC-I06)",
                                control_id.as_str()
                            ),
                        }
                    } else {
                        SecurityControlVerdict {
                            control_id,
                            effective_state: SecurityControlState::NotVerified,
                            passed: false,
                            error_code: Some("USF_SEC_MISSING_ATTESTATION".to_string()),
                            detail: format!(
                                "ausência de atestação válida para '{}'",
                                control_id.as_str()
                            ),
                        }
                    }
                }
                Some(att) => evaluate_single_control(
                    control_id,
                    att,
                    profile,
                    now_ts,
                    active_exception,
                    has_rejected_exception,
                )?,
            };

            if !verdict.passed && first_failure.is_none() {
                first_failure = Some((
                    verdict
                        .error_code
                        .clone()
                        .unwrap_or_else(|| "USF_SEC_BASELINE_FAILED".to_string()),
                    verdict.detail.clone(),
                ));
            }
            controls_verdict.insert(control_id, verdict);
        }

        // Regra composta USF-SEC-I01: conjunção estrita dos 3 controles obrigatórios.
        let baseline_pass = SecurityControlId::ALL
            .iter()
            .all(|id| controls_verdict.get(id).is_some_and(|v| v.passed));

        let (error_code, reason) = if baseline_pass {
            (None, None)
        } else {
            match first_failure {
                Some((code, detail)) => (Some(code), Some(detail)),
                None => (
                    Some("USF_SEC_BASELINE_FAILED".to_string()),
                    Some("um ou mais controles obrigatórios reprovaram no baseline".to_string()),
                ),
            }
        };

        let mut verdict = SecurityBaselineVerdict {
            schema_version: SCHEMA_SEC_BASELINE_VERDICT_V1.to_string(),
            device_id: profile.device_id.clone(),
            baseline_profile_digest: profile.profile_digest.clone(),
            evaluated_at_utc: now_utc.to_string(),
            controls: controls_verdict,
            baseline_pass,
            error_code,
            reason,
            verdict_digest: String::new(),
        };
        verdict.verdict_digest = verdict.compute_digest()?;
        verdict.validate()?;
        Ok(verdict)
    }

    /// Verifica o schema fechado e a integridade criptográfica de um `SecurityBaselineVerdict`.
    pub fn verify_security_baseline_verdict(
        &self,
        verdict: &SecurityBaselineVerdict,
    ) -> Result<(), UsfError> {
        verdict.validate().map_err(|err| UsfError::PolicyDenied {
            detail: format!("SecurityBaselineVerdict inválido ou adulterado: {err}"),
        })
    }

    /// Aplica a fronteira de isolamento econômico *fail-closed* (`FC-07` / `ADV-SA-09`),
    /// retornando [`UsfError::EconIsolationViolation`] diante de qualquer violação.
    pub fn enforce_economic_isolation_payload(
        &self,
        payload: &EconomicPayload,
    ) -> Result<EconomicIsolationReceipt, UsfError> {
        <Self as EconomicIsolationGate>::enforce_economic_isolation(self, payload)
            .map_err(UsfError::from)
    }

    fn finalize_decision(
        &self,
        decision_id: String,
        req: &PolicyRequest,
        verdict: PolicyVerdict,
        granted_permissions: Vec<String>,
        reason: String,
    ) -> Result<PolicyDecision, UsfError> {
        let mut decision = PolicyDecision {
            schema_version: SCHEMA_POLICY_DECISION_V1.to_string(),
            decision_id,
            identity: req.identity.clone(),
            lab_id: req.lab_id.clone(),
            trust_zone: req.trust_zone,
            scope: req.scope,
            verdict,
            granted_permissions,
            reason,
            decision_digest: String::new(),
        };
        decision.decision_digest = compute_decision_digest(&decision)?;
        Ok(decision)
    }
}

impl EconomicIsolationGate for PolicyEngine {
    fn enforce_economic_isolation(
        &self,
        payload: &EconomicPayload,
    ) -> Result<EconomicIsolationReceipt, EconIsolationError> {
        let receipt = StrictEconomicIsolationGate.enforce_economic_isolation(payload)?;
        if !self.is_connected() {
            return Err(EconIsolationError::InvalidPayloadMetadata {
                payload_id: payload.payload_id.clone(),
                detail:
                    "PolicyEngine desconectado: avaliação econômica FC-07 bloqueada fail-closed"
                        .to_string(),
                effective_vote_weight: ECON_VOTE_WEIGHT_INVARIANT,
            });
        }
        Ok(receipt)
    }

    fn evaluate_economic_isolation(&self, payload: &EconomicPayload) -> EconomicIsolationReport {
        build_economic_isolation_report(payload, self.enforce_economic_isolation(payload))
    }

    fn effective_vote_weight(&self, _payload: &EconomicPayload) -> u64 {
        ECON_VOTE_WEIGHT_INVARIANT
    }
}

fn scope_rank(scope: ExecutionScope) -> u8 {
    match scope {
        ExecutionScope::Lab => 0,
        ExecutionScope::Staging => 1,
        ExecutionScope::Production => 2,
    }
}

#[derive(Serialize)]
struct PolicyDecisionDigestView<'a> {
    schema_version: &'a str,
    decision_id: &'a str,
    identity: &'a str,
    lab_id: &'a str,
    trust_zone: TrustZone,
    scope: ExecutionScope,
    verdict: PolicyVerdict,
    granted_permissions: &'a [String],
    reason: &'a str,
}

fn compute_decision_digest(decision: &PolicyDecision) -> Result<String, UsfError> {
    let view = PolicyDecisionDigestView {
        schema_version: &decision.schema_version,
        decision_id: &decision.decision_id,
        identity: &decision.identity,
        lab_id: &decision.lab_id,
        trust_zone: decision.trust_zone,
        scope: decision.scope,
        verdict: decision.verdict,
        granted_permissions: &decision.granted_permissions,
        reason: &decision.reason,
    };
    canonical_struct_digest(&view)
}

/// Limites máximos de recursos permitidos por zona de confiança (`Z0–Z6`).
pub fn zone_resource_ceiling(zone: TrustZone) -> ResourceBudget {
    match zone {
        TrustZone::Z0 => ResourceBudget {
            cpu_millicores: 250,
            memory_mib: 64,
            disk_mib: 0,
            network_egress: NetworkEgress::Deny,
        },
        TrustZone::Z1 => ResourceBudget {
            cpu_millicores: 500,
            memory_mib: 128,
            disk_mib: 32,
            network_egress: NetworkEgress::Deny,
        },
        TrustZone::Z2 => ResourceBudget {
            cpu_millicores: 1000,
            memory_mib: 256,
            disk_mib: 128,
            network_egress: NetworkEgress::Deny,
        },
        TrustZone::Z3 => ResourceBudget {
            cpu_millicores: 2000,
            memory_mib: 512,
            disk_mib: 512,
            network_egress: NetworkEgress::Deny,
        },
        TrustZone::Z4 => ResourceBudget {
            cpu_millicores: 4000,
            memory_mib: 1024,
            disk_mib: 1024,
            network_egress: NetworkEgress::AllowlistOnly,
        },
        TrustZone::Z5 => ResourceBudget {
            cpu_millicores: 8000,
            memory_mib: 2048,
            disk_mib: 4096,
            network_egress: NetworkEgress::AllowlistOnly,
        },
        TrustZone::Z6 => ResourceBudget {
            cpu_millicores: 16000,
            memory_mib: 4096,
            disk_mib: 8192,
            network_egress: NetworkEgress::AllowlistOnly,
        },
    }
}

pub(crate) fn check_zone_budget(
    zone: TrustZone,
    requested: &ResourceBudget,
) -> Result<(), UsfError> {
    requested.validate()?;
    let ceiling = zone_resource_ceiling(zone);
    if requested.cpu_millicores > ceiling.cpu_millicores {
        return Err(UsfError::ResourceBudgetExceeded {
            zone,
            detail: format!(
                "cpu_millicores {} excede limite {}",
                requested.cpu_millicores, ceiling.cpu_millicores
            ),
        });
    }
    if requested.memory_mib > ceiling.memory_mib {
        return Err(UsfError::ResourceBudgetExceeded {
            zone,
            detail: format!(
                "memory_mib {} excede limite {}",
                requested.memory_mib, ceiling.memory_mib
            ),
        });
    }
    if requested.disk_mib > ceiling.disk_mib {
        return Err(UsfError::ResourceBudgetExceeded {
            zone,
            detail: format!(
                "disk_mib {} excede limite {}",
                requested.disk_mib, ceiling.disk_mib
            ),
        });
    }
    if ceiling.network_egress == NetworkEgress::Deny
        && requested.network_egress != NetworkEgress::Deny
    {
        return Err(UsfError::ResourceBudgetExceeded {
            zone,
            detail: "egresso de rede proibido nesta TrustZone".to_string(),
        });
    }
    Ok(())
}
