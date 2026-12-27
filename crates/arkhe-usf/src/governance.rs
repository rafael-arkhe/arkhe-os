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

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, sha256_digest};
use crate::contracts::{
    check_component_substitution, is_valid_lab_id, is_valid_sha256_digest, EventEnvelope,
    EvidenceContract, ExecutionContract, ExecutionIsolationProfile, ExecutionScope, FhsAccessOp,
    FhsAccessRequest, FhsMountPolicy, FilesystemPolicyDecision, FsAccessMode, FsDecisionVerdict,
    FsOperation, IdempotencyLedger, LifecycleRecord, LifecycleState, NetworkEgress,
    PolicyRevocationNotice, ResourceBudget, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_EC_V1, SCHEMA_FS_POLICY_DECISION_V1, SCHEMA_FS_POLICY_REVOCATION_V1,
    SCHEMA_POLICY_DECISION_V1,
};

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
    /// Valida o schema fechado de `PolicyDecision` (`usf.contract.policy-decision.v1`).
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
    pub fn submit_settings_intent(
        &mut self,
        intent: &SettingsIntent,
    ) -> Result<PolicyDecision, UsfError> {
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

fn check_zone_budget(zone: TrustZone, requested: &ResourceBudget) -> Result<(), UsfError> {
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

/// Resultado de execução devolvido pelo `ExecutionBroker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub execution_id: String,
    pub output_digest: String,
    pub output_bytes: Vec<u8>,
    pub replayed_from_idempotency: bool,
}

/// Único ponto autorizado a emitir `EC` autenticado e iniciar execuções (`USF-I04`).
#[derive(Debug)]
pub struct ExecutionBroker {
    broker_id: String,
    broker_secret: String,
    counter: u64,
    idempotency: IdempotencyLedger<(String, Vec<u8>)>,
    last_sequence_by_stream: BTreeMap<String, u64>,
}

impl ExecutionBroker {
    pub fn new(broker_id: impl Into<String>, broker_secret: impl Into<String>) -> Self {
        Self {
            broker_id: broker_id.into(),
            broker_secret: broker_secret.into(),
            counter: 0,
            idempotency: IdempotencyLedger::new(),
            last_sequence_by_stream: BTreeMap::new(),
        }
    }

    pub fn broker_id(&self) -> &str {
        &self.broker_id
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

    /// Verifica se o `EC` foi autenticamente emitido por este `ExecutionBroker` (`USF-I04`).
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
        let expected = self.compute_attestation(ec)?;
        if tag != &expected {
            return Err(UsfError::BrokerRequired {
                detail: format!(
                    "EC '{}' possui atestação inválida ou forjada (USF-I04)",
                    ec.execution_id
                ),
            });
        }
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

        let ((output_digest, output_bytes), replayed) =
            self.idempotency
                .execute_once(&ec.idempotency_key, &event.payload_digest, || {
                    let bytes = executor()?;
                    let digest = sha256_digest(&bytes);
                    Ok((digest, bytes))
                })?;

        self.last_sequence_by_stream
            .insert(stream_id.clone(), event.sequence_no);

        Ok(ExecutionOutcome {
            execution_id: ec.execution_id.clone(),
            output_digest,
            output_bytes,
            replayed_from_idempotency: replayed,
        })
    }

    fn compute_attestation(&self, ec: &ExecutionContract) -> Result<String, UsfError> {
        let mut unsigned = ec.clone();
        unsigned.broker_attestation = None;
        let canonical = crate::canonical::canonicalize_struct(&unsigned)?;
        let material = format!("{}:{}", self.broker_secret, canonical);
        Ok(sha256_digest(material.as_bytes()))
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
