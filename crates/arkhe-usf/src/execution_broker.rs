//! `Execution Broker` (`F3`) — emissor exclusivo de `ExecutionContract` (`EC`) autenticado.
//!
//! Enforça:
//! - `USF-I04`: `ExecutionBroker` é o único emissor autorizado de `EC` autenticado.
//! - `USF-I10`: bloqueio explícito de `LAB-10` em escopo `PRODUCTION`.
//! - `USF-I16`: substituição de componente compatível com `PortContract` (`PC`) e `PolicyDecision`.
//! - `SEC-T-012` / `USF-SEC-I01`: validação *fail-closed* de baseline sob `RO_DIGEST_VERIFIED`.
//! - Monotonicidade estrita de `sequence_no`, idempotência e timeout determinístico (`ec.timeout_ms`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonicalize_struct, sha256_digest};
use crate::contracts::{
    check_component_substitution, EventEnvelope, EvidenceContract, ExecutionContract,
    ExecutionIsolationProfile, ExecutionScope, FhsAccessRequest, FhsMountPolicy, IdempotencyLedger,
    LifecycleRecord, LifecycleState, ResourceBudget, SecurityBaselineVerdict, TrustZone,
    UniversalComponentContract, UsfError, SCHEMA_EC_V1,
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
/// `ec.timeout_ms` de modo determinístico e *fail-closed*.
pub trait ExecutionClock: fmt::Debug + Send + Sync {
    /// Retorna o instante atual em milissegundos em uma escala monotônica.
    fn now_ms(&self) -> u64;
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
}

/// Relógio determinístico controlável em testes e simulações para validar
/// enforcement *fail-closed* de `ec.timeout_ms` sem depender de `sleep`.
#[derive(Debug, Clone)]
pub struct DeterministicClock {
    now_ms: Arc<AtomicU64>,
}

impl DeterministicClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_ms)),
        }
    }

    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.now_ms
            .fetch_add(delta_ms, Ordering::SeqCst)
            .saturating_add(delta_ms)
    }

    pub fn set_ms(&self, value_ms: u64) {
        self.now_ms.store(value_ms, Ordering::SeqCst);
    }
}

impl ExecutionClock for DeterministicClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

/// Único ponto autorizado a emitir `EC` autenticado e iniciar execuções (`USF-I04`).
#[derive(Debug)]
pub struct ExecutionBroker {
    broker_id: String,
    broker_secret: String,
    counter: u64,
    idempotency: IdempotencyLedger<(String, Vec<u8>)>,
    last_sequence_by_stream: BTreeMap<String, u64>,
    clock: Arc<dyn ExecutionClock>,
}

impl ExecutionBroker {
    pub fn new(broker_id: impl Into<String>, broker_secret: impl Into<String>) -> Self {
        Self::with_clock(
            broker_id,
            broker_secret,
            Arc::new(MonotonicSystemClock::new()),
        )
    }

    /// Constrói um `ExecutionBroker` com relógio explícito (ex.: `DeterministicClock`).
    pub fn with_clock(
        broker_id: impl Into<String>,
        broker_secret: impl Into<String>,
        clock: Arc<dyn ExecutionClock>,
    ) -> Self {
        Self {
            broker_id: broker_id.into(),
            broker_secret: broker_secret.into(),
            counter: 0,
            idempotency: IdempotencyLedger::new(),
            last_sequence_by_stream: BTreeMap::new(),
            clock,
        }
    }

    /// Substitui o relógio utilizado para medir `ec.timeout_ms`.
    pub fn set_clock(&mut self, clock: Arc<dyn ExecutionClock>) {
        self.clock = clock;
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

        let clock = Arc::clone(&self.clock);
        let ((output_digest, output_bytes), replayed) =
            self.idempotency
                .execute_once(&ec.idempotency_key, &event.payload_digest, || {
                    let start_ms = clock.now_ms();
                    let result = executor();
                    let end_ms = clock.now_ms();
                    let elapsed_ms = end_ms.checked_sub(start_ms).ok_or_else(|| {
                        UsfError::ExecutionFailed {
                            detail: format!(
                                "relógio não monotônico detectado durante execução '{}' (início={}ms, fim={}ms)",
                                ec.execution_id, start_ms, end_ms
                            ),
                        }
                    })?;
                    if elapsed_ms > ec.timeout_ms {
                        return Err(UsfError::ExecutionTimeout {
                            execution_id: ec.execution_id.clone(),
                            timeout_ms: ec.timeout_ms,
                            elapsed_ms,
                        });
                    }
                    let bytes = result?;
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
        let canonical = canonicalize_struct(&unsigned)?;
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
