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

use arkhe_os_wormgraph::wal::WalConfig;
use arkhe_os_wormgraph::{
    EffectIntentRecord, EffectLedgerError, EffectLedgerPort, EffectState, EffectTransitionRecord,
    IdempotencyMode, SignedOutcomeReport, WormgraphEffectLedger,
};
use ed25519_dalek::SigningKey;
use tempfile::TempDir;

use crate::canonical::{canonicalize_struct, sha256_digest};
use crate::contracts::{
    check_component_substitution, EventEnvelope, EvidenceContract, ExecutionContract,
    ExecutionIsolationProfile, ExecutionScope, FhsAccessRequest, FhsMountPolicy, LifecycleRecord,
    LifecycleState, ResourceBudget, SecurityBaselineVerdict, TrustZone, UniversalComponentContract,
    UsfError, SCHEMA_EC_V1,
};
use crate::governance::{check_zone_budget, PolicyDecision, PolicyEngine, SettingsIntent};
use crate::security_baseline_eval::enforce_security_baseline_for_boot_policy;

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
///
/// Substitui o ledger apenas em memória por `EffectLedgerPort` durável (`AOS-EFFECT-001`)
/// apoiado no WAL SQLite de `arkhe-os-wormgraph` (`ATK-M07`), com separação criptográfica
/// `ATK-M06` (executor) vs `ATK-M08` (verificador independente).
#[derive(Debug)]
pub struct ExecutionBroker {
    broker_id: String,
    broker_secret: String,
    counter: u64,
    attempt_counter: u64,
    effect_ledger: Arc<dyn EffectLedgerPort>,
    verifier_identity: String,
    verifier_signing_key: SigningKey,
    last_sequence_by_stream: BTreeMap<String, u64>,
    clock: Arc<dyn ExecutionClock>,
    _owned_ledger_dir: Option<TempDir>,
}

impl ExecutionBroker {
    pub fn new(broker_id: impl Into<String>, broker_secret: impl Into<String>) -> Self {
        Self::with_clock(
            broker_id,
            broker_secret,
            Arc::new(MonotonicSystemClock::new()),
        )
    }

    /// Constrói um `ExecutionBroker` com relógio explícito (ex.: `DeterministicClock`)
    /// apoiado em um `WormgraphEffectLedger` durável em disco (SQLite WAL `synchronous=FULL`).
    pub fn with_clock(
        broker_id: impl Into<String>,
        broker_secret: impl Into<String>,
        clock: Arc<dyn ExecutionClock>,
    ) -> Self {
        let owned_dir =
            TempDir::new().expect("falha ao criar diretório temporário para WormgraphEffectLedger");
        let ledger = WormgraphEffectLedger::open(WalConfig::new(owned_dir.path()))
            .expect("falha ao abrir WormgraphEffectLedger durável");
        let mut broker =
            Self::with_clock_and_effect_ledger(broker_id, broker_secret, clock, Arc::new(ledger));
        broker._owned_ledger_dir = Some(owned_dir);
        broker
    }

    /// Constrói um `ExecutionBroker` conectado a um `EffectLedgerPort` durável explícito.
    pub fn with_effect_ledger(
        broker_id: impl Into<String>,
        broker_secret: impl Into<String>,
        effect_ledger: Arc<dyn EffectLedgerPort>,
    ) -> Self {
        Self::with_clock_and_effect_ledger(
            broker_id,
            broker_secret,
            Arc::new(MonotonicSystemClock::new()),
            effect_ledger,
        )
    }

    /// Constrói um `ExecutionBroker` com relógio e `EffectLedgerPort` explícitos.
    pub fn with_clock_and_effect_ledger(
        broker_id: impl Into<String>,
        broker_secret: impl Into<String>,
        clock: Arc<dyn ExecutionClock>,
        effect_ledger: Arc<dyn EffectLedgerPort>,
    ) -> Self {
        let broker_id = broker_id.into();
        let broker_secret = broker_secret.into();
        let verifier_identity = format!("atk-m08:verifier:{broker_id}");
        let verifier_seed = *blake3::hash(
            format!("ARKHE/ATK-M08/VERIFIER-KEY/v1:{broker_id}:{broker_secret}").as_bytes(),
        )
        .as_bytes();
        let verifier_signing_key = SigningKey::from_bytes(&verifier_seed);
        Self {
            broker_id,
            broker_secret,
            counter: 0,
            attempt_counter: 0,
            effect_ledger,
            verifier_identity,
            verifier_signing_key,
            last_sequence_by_stream: BTreeMap::new(),
            clock,
            _owned_ledger_dir: None,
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
