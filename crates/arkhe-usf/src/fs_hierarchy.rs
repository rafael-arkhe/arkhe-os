//! Mediador normativo `FilesystemPolicyMountManager` (`USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2`).
//!
//! Integra de forma obrigatória e *fail-closed*:
//! - `USF-FND-003` -> `PolicyEngine` (`Plane::T`)
//! - `USF-EXEC-002` -> `ExecutionBroker` + `ExecutionIsolationProfile` (`LAB-13`)
//! - `USF-SYS-002` -> `ProtectedFsBackend` sobre `Lab12KvWalStore` (`LAB-12`)
//!
//! Invariantes aplicadas: `FS-I01`, `FS-I02`, `FS-I04`, `FS-I05`, `FS-I06`, `FS-I07`,
//! `FS-I08`, `FS-I09`, `FS-I10`, `FS-I11`, `FS-I14`, `FS-I16`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{canonicalize_struct, sha256_digest};
use crate::contracts::{
    parse_utc_timestamp, ArtifactPublicationState, ControlledDataExchangeRecord,
    ControlledDataExchangeState, EvidenceVerdict, ExecutionIsolationProfile,
    FilesystemObjectDescriptor, FilesystemPolicyDecision, FsAccessMode, FsConformanceEvidence,
    FsDurabilityClass, FsIntegrityAlgorithm, FsObjectState, FsOperation, FsStorageClass,
    PolicyRevocationNotice, TemporaryObjectMetadata, TemporaryObjectState, UsfError,
    WriteLifecycleState, SCHEMA_FS_CONTROLLED_EXCHANGE_V1, SCHEMA_FS_OBJECT_DESCRIPTOR_V1,
    SCHEMA_FS_TEMPORARY_OBJECT_V1,
};
use crate::governance::{ExecutionBroker, PolicyEngine};
use crate::labs::Lab12KvWalStore;

/// Contexto completo de uma operação de sistema de arquivos avaliada por `OperationAllowed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsAccessContext {
    pub principal_id: String,
    pub project_id: String,
    pub execution_id: String,
    pub object_id: String,
    pub operation: FsOperation,
    pub access_mode: FsAccessMode,
    pub resource_scope: String,
    pub now_utc: String,
}

/// Credencial selada de mediação emitida exclusivamente pelo `FilesystemPolicyMountManager`.
///
/// O construtor é privado a este módulo; o backend `ProtectedFsBackend` rejeita *fail-closed*
/// qualquer tentativa de acesso direto ou com token adulterado (`FS-I01`, `FS-I02`, `FS-I14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerCapabilityToken {
    token_id: String,
    policy_decision_id: String,
    nonce: String,
    execution_id: String,
    project_id: String,
    object_id: String,
    operation: FsOperation,
    token_digest: String,
}

impl ManagerCapabilityToken {
    /// Identificador único do token de mediação.
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Digest criptográfico vinculado ao segredo do mediador.
    pub fn token_digest(&self) -> &str {
        &self.token_digest
    }
}

/// Entrada serializada persistida no WAL do backend `LAB-12` (`USF-SYS-002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendStoredPayload {
    object_id: String,
    project_id: String,
    content_digest: String,
    payload_hex: String,
}

/// Backend de filesystem protegido (`USF-SYS-002` sobre `LAB-12`) que exige mediação
/// obrigatória por `ManagerCapabilityToken` + `FilesystemPolicyDecision`.
#[derive(Debug, Clone)]
pub struct ProtectedFsBackend {
    manager_id: String,
    manager_secret: String,
    kv_wal: Lab12KvWalStore,
}

impl ProtectedFsBackend {
    fn new(manager_id: String, manager_secret: String) -> Self {
        Self {
            manager_id,
            manager_secret,
            kv_wal: Lab12KvWalStore::new(),
        }
    }

    fn compute_token_digest(&self, token_id: &str, decision: &FilesystemPolicyDecision) -> String {
        let material = format!(
            "{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.manager_id,
            self.manager_secret,
            token_id,
            decision.policy_decision_id,
            decision.nonce,
            decision.execution_id,
            decision.project_id,
            decision.object_id,
            decision.operation.as_str()
        );
        sha256_digest(material.as_bytes())
    }

    fn verify_token(
        &self,
        token: &ManagerCapabilityToken,
        decision: &FilesystemPolicyDecision,
    ) -> Result<(), UsfError> {
        decision.validate()?;
        if token.policy_decision_id != decision.policy_decision_id
            || token.nonce != decision.nonce
            || token.execution_id != decision.execution_id
            || token.project_id != decision.project_id
            || token.object_id != decision.object_id
            || token.operation != decision.operation
        {
            return Err(UsfError::PolicyDenied {
                detail: "ManagerCapabilityToken diverge da FilesystemPolicyDecision vinculada (FS-I01 / FS-I02)"
                    .to_string(),
            });
        }
        let expected = self.compute_token_digest(&token.token_id, decision);
        if token.token_digest != expected {
            return Err(UsfError::PolicyDenied {
                detail: "ManagerCapabilityToken inválido ou forjado rejeitado fail-closed pelo backend (FS-I01 / FS-I14)"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Escrita mediada no WAL do `LAB-12` (exige `ManagerCapabilityToken` + `FilesystemPolicyDecision`).
    fn put_mediated(
        &mut self,
        token: &ManagerCapabilityToken,
        decision: &FilesystemPolicyDecision,
        wal_key: &str,
        payload: &BackendStoredPayload,
    ) -> Result<String, UsfError> {
        self.verify_token(token, decision)?;
        let json = canonicalize_struct(payload)?;
        let entry = self.kv_wal.put(wal_key, &json)?;
        Ok(entry.entry_hash.clone())
    }

    /// Leitura mediada no WAL do `LAB-12` (exige `ManagerCapabilityToken` + `FilesystemPolicyDecision`).
    fn get_mediated(
        &self,
        token: &ManagerCapabilityToken,
        decision: &FilesystemPolicyDecision,
        wal_key: &str,
    ) -> Result<Option<BackendStoredPayload>, UsfError> {
        self.verify_token(token, decision)?;
        self.kv_wal.verify_wal_chain()?;
        let Some(raw) = self.kv_wal.get(wal_key) else {
            return Ok(None);
        };
        let parsed: BackendStoredPayload = crate::canonical::parse_closed_json(raw.as_bytes())?;
        Ok(Some(parsed))
    }

    /// Consulta interna exclusiva para reconciliação autenticada (`fs.recovery.reconcile`).
    fn inspect_for_reconcile(
        &self,
        token: &ManagerCapabilityToken,
        decision: &FilesystemPolicyDecision,
        wal_key: &str,
    ) -> Result<Option<BackendStoredPayload>, UsfError> {
        if decision.operation != FsOperation::RecoveryReconcile {
            return Err(UsfError::PolicyDenied {
                detail: "inspeção de reconciliação exige operação fs.recovery.reconcile"
                    .to_string(),
            });
        }
        self.get_mediated(token, decision, wal_key)
    }

    /// Tentativa direta de escrita contornando `FilesystemPolicyMountManager` -> *fail-closed* (`FS-I01`, `FS-I02`, `FS-I14`).
    pub fn attempt_direct_write_bypass(
        &mut self,
        wal_key: &str,
        _payload: &[u8],
    ) -> Result<(), UsfError> {
        Err(UsfError::PolicyDenied {
            detail: format!(
                "acesso direto ao backend LAB-12 para '{wal_key}' contornando FilesystemPolicyMountManager é proibido fail-closed (FS-I01 / FS-I02 / FS-I14)"
            ),
        })
    }

    /// Tentativa direta de leitura contornando `FilesystemPolicyMountManager` -> *fail-closed* (`FS-I01`, `FS-I02`, `FS-I14`).
    pub fn attempt_direct_read_bypass(&self, wal_key: &str) -> Result<Vec<u8>, UsfError> {
        Err(UsfError::PolicyDenied {
            detail: format!(
                "leitura direta no backend LAB-12 para '{wal_key}' contornando FilesystemPolicyMountManager é proibida fail-closed (FS-I01 / FS-I02 / FS-I14)"
            ),
        })
    }

    /// Verifica a integridade integral da cadeia SHA-256 do WAL do `LAB-12`.
    pub fn verify_wal_integrity(&self) -> Result<(), UsfError> {
        self.kv_wal.verify_wal_chain()
    }
}

/// Montagem ou projeção ativa gerenciada pelo `FilesystemPolicyMountManager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveMount {
    pub mount_id: String,
    pub project_id: String,
    pub execution_id: String,
    pub object_id: String,
    pub access_mode: FsAccessMode,
    pub resource_scope: String,
    pub policy_decision_id: String,
    pub nonce: String,
    pub revoked: bool,
}

/// Registro gerenciado de artefato publicado ou em estágio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedArtifact {
    pub descriptor: FilesystemObjectDescriptor,
    pub publication_state: ArtifactPublicationState,
    pub content_digest: String,
    pub idempotency_key: String,
    pub wal_key: String,
}

/// Registro gerenciado de evidência imutável/WORM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedEvidence {
    pub descriptor: FilesystemObjectDescriptor,
    pub content_digest: String,
    pub wal_key: String,
}

/// Diário de escrita durável indexado por `(idempotency_key, object_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteJournalEntry {
    pub idempotency_key: String,
    pub object_id: String,
    pub project_id: String,
    pub expected_content_digest: String,
    pub wal_key: String,
    pub state: WriteLifecycleState,
    pub history: Vec<WriteLifecycleState>,
}

/// Relatório estruturado de coleta de lixo (*garbage collection*).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub collected_object_ids: Vec<String>,
    pub protected_quarantined_object_ids: Vec<String>,
}

/// Relatório estruturado de limpeza de temporários (`/usf/tmp/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporaryCleanupReport {
    pub cleaned_temporary_ids: Vec<String>,
    pub preserved_temporary_ids: Vec<String>,
}

/// Resultado de reconciliação `fs.recovery.reconcile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub final_write_state: WriteLifecycleState,
    pub publication_state: Option<ArtifactPublicationState>,
    pub evidence: FsConformanceEvidence,
}

/// Mediador obrigatório entre `PolicyEngine` (`USF-FND-003`), `ExecutionBroker`
/// (`USF-EXEC-002`) e `ProtectedFsBackend` (`LAB-12` / `USF-SYS-002`).
#[derive(Debug)]
pub struct FilesystemPolicyMountManager {
    manager_id: String,
    token_counter: u64,
    mount_counter: u64,
    exchange_counter: u64,
    used_nonces: BTreeSet<String>,
    revoked_decisions: BTreeSet<String>,
    revoked_nonces: BTreeSet<String>,
    mounts: BTreeMap<String, ActiveMount>,
    exchanges: BTreeMap<String, ControlledDataExchangeRecord>,
    artifacts: BTreeMap<String, ManagedArtifact>,
    evidences: BTreeMap<String, ManagedEvidence>,
    temporaries: BTreeMap<String, TemporaryObjectMetadata>,
    write_journal: BTreeMap<(String, String), WriteJournalEntry>,
    backend: ProtectedFsBackend,
}

impl FilesystemPolicyMountManager {
    /// Cria um novo mediador com backend `LAB-12` vinculado exclusivamente ao seu segredo.
    pub fn new(manager_id: impl Into<String>, manager_secret: impl Into<String>) -> Self {
        let id = manager_id.into();
        let secret = manager_secret.into();
        let backend = ProtectedFsBackend::new(id.clone(), secret);
        Self {
            manager_id: id,
            token_counter: 0,
            mount_counter: 0,
            exchange_counter: 0,
            used_nonces: BTreeSet::new(),
            revoked_decisions: BTreeSet::new(),
            revoked_nonces: BTreeSet::new(),
            mounts: BTreeMap::new(),
            exchanges: BTreeMap::new(),
            artifacts: BTreeMap::new(),
            evidences: BTreeMap::new(),
            temporaries: BTreeMap::new(),
            write_journal: BTreeMap::new(),
            backend,
        }
    }

    /// Identificador do mediador.
    pub fn manager_id(&self) -> &str {
        &self.manager_id
    }

    /// Acesso somente-leitura ao backend protegido (ex.: para auditoria de WAL ou teste de bypass).
    pub fn backend(&self) -> &ProtectedFsBackend {
        &self.backend
    }

    /// Acesso mutável ao backend protegido (usado em testes adversariais de bypass direto).
    pub fn backend_mut(&mut self) -> &mut ProtectedFsBackend {
        &mut self.backend
    }

    /// Consulta uma montagem pelo identificador.
    pub fn get_mount(&self, mount_id: &str) -> Option<&ActiveMount> {
        self.mounts.get(mount_id)
    }

    /// Consulta um artefato gerenciado pelo `object_id`.
    pub fn get_artifact(&self, object_id: &str) -> Option<&ManagedArtifact> {
        self.artifacts.get(object_id)
    }

    /// Consulta uma evidência WORM pelo `object_id`.
    pub fn get_evidence(&self, object_id: &str) -> Option<&ManagedEvidence> {
        self.evidences.get(object_id)
    }

    /// Consulta metadados de objeto temporário pelo `temporary_object_id`.
    pub fn get_temporary(&self, temporary_object_id: &str) -> Option<&TemporaryObjectMetadata> {
        self.temporaries.get(temporary_object_id)
    }

    /// Consulta registro de intercâmbio controlado pelo `exchange_id`.
    pub fn get_exchange(&self, exchange_id: &str) -> Option<&ControlledDataExchangeRecord> {
        self.exchanges.get(exchange_id)
    }

    /// Consulta entrada do diário de escrita por `(idempotency_key, object_id)`.
    pub fn get_write_journal(
        &self,
        idempotency_key: &str,
        object_id: &str,
    ) -> Option<&WriteJournalEntry> {
        self.write_journal
            .get(&(idempotency_key.to_string(), object_id.to_string()))
    }

    /// Avalia `OperationAllowed` em modo estritamente *fail-closed*, consumindo `nonce`
    /// contra replay e emitindo `ManagerCapabilityToken`.
    pub fn authorize_operation(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
    ) -> Result<ManagerCapabilityToken, UsfError> {
        // 1. PolicyEngine conectado e decisão íntegra + ALLOW (FS-I01 / FS-I14)
        policy_engine.verify_fs_policy_decision(decision)?;

        // 2. Perfil de isolamento confirmado pelo ExecutionBroker (USF-EXEC-002 / FS-I09)
        broker.validate_isolation_profile(isolation_profile)?;
        if isolation_profile.execution_id != decision.execution_id
            || isolation_profile.isolation_profile_id != decision.execution_isolation_profile_id
        {
            return Err(UsfError::PolicyDenied {
                detail: "ExecutionIsolationProfile diverge de FilesystemPolicyDecision (FS-I09)"
                    .to_string(),
            });
        }

        // 3. Revogação e anti-replay de nonce
        if self
            .revoked_decisions
            .contains(&decision.policy_decision_id)
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "FilesystemPolicyDecision '{}' foi revogada no mediador",
                    decision.policy_decision_id
                ),
            });
        }
        if self.revoked_nonces.contains(&decision.nonce) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "nonce '{}' foi revogado e não pode ser usado",
                    decision.nonce
                ),
            });
        }
        if self.used_nonces.contains(&decision.nonce) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "replay de nonce '{}' rejeitado fail-closed (FS-AUTH-001)",
                    decision.nonce
                ),
            });
        }

        // 4. Expiração UTC estrita (parsing RFC 3339 fail-closed via `parse_utc_timestamp`)
        let now_ts = parse_utc_timestamp(&ctx.now_utc).map_err(|err| UsfError::PolicyDenied {
            detail: format!(
                "timestamp atual inválido em FsAccessContext ('{}'): {err}",
                ctx.now_utc
            ),
        })?;
        let expires_ts = parse_utc_timestamp(&decision.expires_at_utc).map_err(|err| {
            UsfError::PolicyDenied {
                detail: format!(
                    "FilesystemPolicyDecision '{}' possui expires_at_utc inválido ('{}'): {err}",
                    decision.policy_decision_id, decision.expires_at_utc
                ),
            }
        })?;
        if now_ts >= expires_ts {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "FilesystemPolicyDecision '{}' expirada (now='{}', expires_at='{}')",
                    decision.policy_decision_id, ctx.now_utc, decision.expires_at_utc
                ),
            });
        }

        // 5. Binding completo da requisição (OperationAllowed)
        if decision.principal_id != ctx.principal_id
            || decision.project_id != ctx.project_id
            || decision.execution_id != ctx.execution_id
            || decision.object_id != ctx.object_id
            || decision.operation != ctx.operation
            || decision.access_mode != ctx.access_mode
            || decision.resource_scope != ctx.resource_scope
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "binding da requisição diverge de FilesystemPolicyDecision '{}'",
                    decision.policy_decision_id
                ),
            });
        }

        // 6. Validação de escopo de projeto e bloqueio de traversal/escape (FS-I04)
        validate_resource_scope(
            &ctx.resource_scope,
            &ctx.project_id,
            &ctx.execution_id,
            ctx.operation,
            ctx.access_mode,
        )?;

        // 7. Consumo definitivo de nonce e emissão do token selado
        self.used_nonces.insert(decision.nonce.clone());
        self.token_counter += 1;
        let token_id = format!("mct-{:06}", self.token_counter);
        let token_digest = self.backend.compute_token_digest(&token_id, decision);

        Ok(ManagerCapabilityToken {
            token_id,
            policy_decision_id: decision.policy_decision_id.clone(),
            nonce: decision.nonce.clone(),
            execution_id: decision.execution_id.clone(),
            project_id: decision.project_id.clone(),
            object_id: decision.object_id.clone(),
            operation: decision.operation,
            token_digest,
        })
    }

    /// Publica um artefato de forma atômica em 2 fases (`INTENT_DURABLE -> EFFECT_STARTED ->
    /// EFFECT_CONFIRMED -> RESULT_DURABLE`), validando identidade `(SHA-256, content_digest)`
    /// e bloqueando sobrescrita ou colisão divergente (`FS-I05`, `FS-I06`, `FS-I16`).
    #[allow(clippy::too_many_arguments)]
    pub fn publish_artifact_atomic(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        idempotency_key: &str,
        payload: &[u8],
    ) -> Result<ManagedArtifact, UsfError> {
        if ctx.operation != FsOperation::ObjectPublish {
            return Err(UsfError::PolicyDenied {
                detail: "publicação atômica exige operação fs.object.publish".to_string(),
            });
        }
        let token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let content_digest = sha256_digest(payload);

        // Proibição de sobrescrita e detecção de colisão divergente (FS-ART-002 / FS-I05 / FS-I06)
        if let Some(existing) = self.artifacts.get(&ctx.object_id) {
            if existing.content_digest != content_digest {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: ctx.object_id.clone(),
                    detail: format!(
                        "sobrescrita ou colisão divergente proibida para artefato imutável '{}' (existente={}, recebido={})",
                        ctx.object_id, existing.content_digest, content_digest
                    ),
                });
            }
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: ctx.object_id.clone(),
                detail: format!(
                    "artefato '{}' já publicado em estado {:?}: sobrescrita é proibida (FS-I05)",
                    ctx.object_id, existing.publication_state
                ),
            });
        }

        // Fase 1: INTENT_DURABLE + STAGED -> VALIDATING
        let wal_key = format!("projects/{}/artifacts/{}", ctx.project_id, ctx.object_id);
        let mut pub_state = ArtifactPublicationState::Staged;
        pub_state = pub_state.transition(ArtifactPublicationState::Validating)?;

        let mut journal = WriteJournalEntry {
            idempotency_key: idempotency_key.to_string(),
            object_id: ctx.object_id.clone(),
            project_id: ctx.project_id.clone(),
            expected_content_digest: content_digest.clone(),
            wal_key: wal_key.clone(),
            state: WriteLifecycleState::IntentDurable,
            history: vec![WriteLifecycleState::IntentDurable],
        };

        // Fase 2: EFFECT_STARTED + COMMITTING
        journal.state = journal
            .state
            .transition(WriteLifecycleState::EffectStarted)?;
        journal.history.push(journal.state);
        pub_state = pub_state.transition(ArtifactPublicationState::Committing)?;

        let stored_payload = BackendStoredPayload {
            object_id: ctx.object_id.clone(),
            project_id: ctx.project_id.clone(),
            content_digest: content_digest.clone(),
            payload_hex: hex::encode(payload),
        };
        self.backend
            .put_mediated(&token, decision, &wal_key, &stored_payload)?;

        // Confirmação: EFFECT_CONFIRMED -> RESULT_DURABLE + PUBLISHED
        journal.state = journal
            .state
            .transition(WriteLifecycleState::EffectConfirmed)?;
        journal.history.push(journal.state);
        journal.state = journal
            .state
            .transition(WriteLifecycleState::ResultDurable)?;
        journal.history.push(journal.state);
        pub_state = pub_state.transition(ArtifactPublicationState::Published)?;

        let descriptor = FilesystemObjectDescriptor {
            schema_version: SCHEMA_FS_OBJECT_DESCRIPTOR_V1.to_string(),
            object_id: ctx.object_id.clone(),
            project_id: Some(ctx.project_id.clone()),
            is_authorized_global: false,
            owner_principal: ctx.principal_id.clone(),
            storage_class: FsStorageClass::DurableImmutable,
            retention_policy_id: "ret.artifact.immutable.v1".to_string(),
            durability_class: FsDurabilityClass::ReplicatedQuorum,
            deletion_authority: "policy.retention.governance".to_string(),
            recovery_policy_id: "rec.artifact.reconcile.v1".to_string(),
            integrity_algorithm: FsIntegrityAlgorithm::Sha256,
            content_digest: Some(content_digest.clone()),
            creation_execution_id: Some(ctx.execution_id.clone()),
            object_state: FsObjectState::PublishedImmutable,
        };
        descriptor.validate()?;

        let managed = ManagedArtifact {
            descriptor,
            publication_state: pub_state,
            content_digest,
            idempotency_key: idempotency_key.to_string(),
            wal_key,
        };
        self.write_journal.insert(
            (idempotency_key.to_string(), ctx.object_id.clone()),
            journal,
        );
        self.artifacts
            .insert(ctx.object_id.clone(), managed.clone());
        Ok(managed)
    }

    /// Simula perda de resposta do backend durante publicação de artefato:
    /// se `backend_committed == true`, o backend grava o payload mas a orquestração registra
    /// `EFFECT_UNKNOWN_QUARANTINED` e `ArtifactPublicationState::Unknown`.
    /// Se `backend_committed == false`, o efeito no backend permanece ausente/incerto.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_artifact_simulated_uncertain_outcome(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        idempotency_key: &str,
        payload: &[u8],
        backend_committed: bool,
    ) -> Result<ManagedArtifact, UsfError> {
        if ctx.operation != FsOperation::ObjectPublish {
            return Err(UsfError::PolicyDenied {
                detail: "publicação exige operação fs.object.publish".to_string(),
            });
        }
        let token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let content_digest = sha256_digest(payload);
        let wal_key = format!("projects/{}/artifacts/{}", ctx.project_id, ctx.object_id);

        let mut pub_state = ArtifactPublicationState::Staged;
        pub_state = pub_state.transition(ArtifactPublicationState::Validating)?;
        pub_state = pub_state.transition(ArtifactPublicationState::Committing)?;

        let mut journal = WriteJournalEntry {
            idempotency_key: idempotency_key.to_string(),
            object_id: ctx.object_id.clone(),
            project_id: ctx.project_id.clone(),
            expected_content_digest: content_digest.clone(),
            wal_key: wal_key.clone(),
            state: WriteLifecycleState::IntentDurable,
            history: vec![WriteLifecycleState::IntentDurable],
        };
        journal.state = journal
            .state
            .transition(WriteLifecycleState::EffectStarted)?;
        journal.history.push(journal.state);

        if backend_committed {
            let stored_payload = BackendStoredPayload {
                object_id: ctx.object_id.clone(),
                project_id: ctx.project_id.clone(),
                content_digest: content_digest.clone(),
                payload_hex: hex::encode(payload),
            };
            self.backend
                .put_mediated(&token, decision, &wal_key, &stored_payload)?;
        }

        // Resposta perdida: entra em quarentena incerta (nunca promove para PUBLISHED!)
        journal.state = journal
            .state
            .transition(WriteLifecycleState::EffectUnknownQuarantined)?;
        journal.history.push(journal.state);
        pub_state = pub_state.transition(ArtifactPublicationState::Unknown)?;

        let descriptor = FilesystemObjectDescriptor {
            schema_version: SCHEMA_FS_OBJECT_DESCRIPTOR_V1.to_string(),
            object_id: ctx.object_id.clone(),
            project_id: Some(ctx.project_id.clone()),
            is_authorized_global: false,
            owner_principal: ctx.principal_id.clone(),
            storage_class: FsStorageClass::DurableImmutable,
            retention_policy_id: "ret.artifact.immutable.v1".to_string(),
            durability_class: FsDurabilityClass::ReplicatedQuorum,
            deletion_authority: "policy.retention.governance".to_string(),
            recovery_policy_id: "rec.artifact.reconcile.v1".to_string(),
            integrity_algorithm: FsIntegrityAlgorithm::Sha256,
            content_digest: Some(content_digest.clone()),
            creation_execution_id: Some(ctx.execution_id.clone()),
            object_state: FsObjectState::Quarantined,
        };
        descriptor.validate()?;

        let managed = ManagedArtifact {
            descriptor,
            publication_state: pub_state,
            content_digest,
            idempotency_key: idempotency_key.to_string(),
            wal_key,
        };
        self.write_journal.insert(
            (idempotency_key.to_string(), ctx.object_id.clone()),
            journal,
        );
        self.artifacts
            .insert(ctx.object_id.clone(), managed.clone());
        Ok(managed)
    }

    /// Bloqueia *fail-closed* qualquer tentativa de promover diretamente um artefato `UNKNOWN`
    /// para `PUBLISHED` sem passar por `fs.recovery.reconcile` (`FS-ART-003`).
    pub fn attempt_direct_promote_artifact(&mut self, object_id: &str) -> Result<(), UsfError> {
        let Some(artifact) = self.artifacts.get(object_id) else {
            return Err(UsfError::ArtifactNotFound {
                digest: object_id.to_string(),
            });
        };
        artifact
            .publication_state
            .transition(ArtifactPublicationState::Published)?;
        Ok(())
    }

    /// Lê um objeto publicado de um projeto sob autorização do mediador (`FS-I04`).
    pub fn read_artifact(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
    ) -> Result<Vec<u8>, UsfError> {
        if !matches!(
            ctx.operation,
            FsOperation::ObjectRead | FsOperation::ObjectResolve
        ) {
            return Err(UsfError::PolicyDenied {
                detail: "leitura de artefato exige fs.object.read ou fs.object.resolve".to_string(),
            });
        }
        let token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let Some(artifact) = self.artifacts.get(&ctx.object_id) else {
            return Err(UsfError::ArtifactNotFound {
                digest: ctx.object_id.clone(),
            });
        };
        if artifact.descriptor.project_id.as_deref() != Some(ctx.project_id.as_str()) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "isolamento entre projetos violado: objeto '{}' não pertence ao projeto '{}' (FS-I04)",
                    ctx.object_id, ctx.project_id
                ),
            });
        }
        let stored = self
            .backend
            .get_mediated(&token, decision, &artifact.wal_key)?
            .ok_or_else(|| UsfError::ArtifactNotFound {
                digest: artifact.content_digest.clone(),
            })?;
        let bytes =
            hex::decode(&stored.payload_hex).map_err(|err| UsfError::ArtifactIntegrity {
                artifact_id: ctx.object_id.clone(),
                detail: format!("payload corrompido no backend: {err}"),
            })?;
        let recomputed = sha256_digest(&bytes);
        if recomputed != artifact.content_digest {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: ctx.object_id.clone(),
                detail: format!(
                    "digest divergente na leitura: esperado '{}', calculado '{recomputed}'",
                    artifact.content_digest
                ),
            });
        }
        Ok(bytes)
    }

    /// Cria montagem/projeção (`READ_ONLY_ARTIFACT_PROJECTION` ou `CONTROLLED_DATA_EXCHANGE`).
    pub fn create_mount(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
    ) -> Result<ActiveMount, UsfError> {
        if !matches!(
            ctx.operation,
            FsOperation::MountCreate | FsOperation::ObjectProject
        ) {
            return Err(UsfError::PolicyDenied {
                detail: "criação de montagem exige fs.mount.create ou fs.object.project"
                    .to_string(),
            });
        }
        if !matches!(
            ctx.access_mode,
            FsAccessMode::ReadOnlyArtifactProjection | FsAccessMode::ControlledDataExchange
        ) {
            return Err(UsfError::PolicyDenied {
                detail: "montagem/projeção exige READ_ONLY_ARTIFACT_PROJECTION ou CONTROLLED_DATA_EXCHANGE"
                    .to_string(),
            });
        }
        let _token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        // Verifica que o objeto existe e pertence ao escopo autorizado
        let Some(artifact) = self.artifacts.get(&ctx.object_id) else {
            return Err(UsfError::ArtifactNotFound {
                digest: ctx.object_id.clone(),
            });
        };
        if ctx.access_mode == FsAccessMode::ReadOnlyArtifactProjection
            && artifact.descriptor.project_id.as_deref() != Some(ctx.project_id.as_str())
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "projeção fora de escopo bloqueada: objeto '{}' não pertence ao projeto '{}' (FS-I04)",
                    ctx.object_id, ctx.project_id
                ),
            });
        }

        self.mount_counter += 1;
        let mount = ActiveMount {
            mount_id: format!("mnt-{:06}", self.mount_counter),
            project_id: ctx.project_id.clone(),
            execution_id: ctx.execution_id.clone(),
            object_id: ctx.object_id.clone(),
            access_mode: ctx.access_mode,
            resource_scope: ctx.resource_scope.clone(),
            policy_decision_id: decision.policy_decision_id.clone(),
            nonce: decision.nonce.clone(),
            revoked: false,
        };
        self.mounts.insert(mount.mount_id.clone(), mount.clone());
        Ok(mount)
    }

    /// Lê conteúdo através de uma montagem/projeção ativa, bloqueando acessos após revogação.
    pub fn read_via_mount(
        &mut self,
        mount_id: &str,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
    ) -> Result<Vec<u8>, UsfError> {
        let mount = self
            .mounts
            .get(mount_id)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: format!("montagem '{mount_id}' não encontrada"),
            })?
            .clone();

        if mount.revoked
            || self.revoked_decisions.contains(&mount.policy_decision_id)
            || self.revoked_nonces.contains(&mount.nonce)
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "montagem '{mount_id}' foi revogada: acesso subsequente bloqueado fail-closed"
                ),
            });
        }
        if mount.object_id != ctx.object_id || mount.execution_id != ctx.execution_id {
            return Err(UsfError::PolicyDenied {
                detail: format!("contexto de acesso diverge da montagem '{mount_id}' (FS-I04)"),
            });
        }

        let token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;
        let artifact =
            self.artifacts
                .get(&mount.object_id)
                .ok_or_else(|| UsfError::ArtifactNotFound {
                    digest: mount.object_id.clone(),
                })?;
        let stored = self
            .backend
            .get_mediated(&token, decision, &artifact.wal_key)?
            .ok_or_else(|| UsfError::ArtifactNotFound {
                digest: artifact.content_digest.clone(),
            })?;
        hex::decode(&stored.payload_hex).map_err(|err| UsfError::ArtifactIntegrity {
            artifact_id: mount.object_id,
            detail: format!("payload corrompido: {err}"),
        })
    }

    /// Rejeita *fail-closed* qualquer tentativa de escrita em projeção read-only.
    pub fn write_via_mount(&self, mount_id: &str, _data: &[u8]) -> Result<(), UsfError> {
        let Some(mount) = self.mounts.get(mount_id) else {
            return Err(UsfError::PolicyDenied {
                detail: format!("montagem '{mount_id}' não encontrada"),
            });
        };
        if mount.revoked {
            return Err(UsfError::PolicyDenied {
                detail: format!("montagem '{mount_id}' foi revogada"),
            });
        }
        if mount.access_mode == FsAccessMode::ReadOnlyArtifactProjection {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "escrita em projeção somente-leitura '{mount_id}' (READ_ONLY_ARTIFACT_PROJECTION) é proibida fail-closed"
                ),
            });
        }
        Err(UsfError::PolicyDenied {
            detail: "escrita direta por montagem exige operação explícita mediada".to_string(),
        })
    }

    /// Revoga imediatamente uma montagem/projeção mediante `PolicyRevocationNotice` (`fs.mount.revoke`),
    /// invalidando a decisão e o `nonce` associados.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_mount(
        &mut self,
        mount_id: &str,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        notice: &PolicyRevocationNotice,
    ) -> Result<(), UsfError> {
        if ctx.operation != FsOperation::MountRevoke {
            return Err(UsfError::PolicyDenied {
                detail: "revogação de montagem exige operação fs.mount.revoke".to_string(),
            });
        }
        policy_engine.verify_fs_revocation_notice(notice)?;
        let _token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let mount = self
            .mounts
            .get_mut(mount_id)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: format!("montagem '{mount_id}' não encontrada para revogação"),
            })?;
        mount.revoked = true;
        self.revoked_decisions
            .insert(mount.policy_decision_id.clone());
        self.revoked_nonces.insert(mount.nonce.clone());
        if let Some(ref target_id) = notice.target_policy_decision_id {
            self.revoked_decisions.insert(target_id.clone());
        }
        Ok(())
    }

    /// Cria registro de intercâmbio controlado (`fs.exchange.create`) entre projetos.
    #[allow(clippy::too_many_arguments)]
    pub fn create_exchange(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        target_project_id: impl Into<String>,
    ) -> Result<ControlledDataExchangeRecord, UsfError> {
        if ctx.operation != FsOperation::ExchangeCreate
            || ctx.access_mode != FsAccessMode::ControlledDataExchange
        {
            return Err(UsfError::PolicyDenied {
                detail:
                    "intercâmbio controlado exige fs.exchange.create e CONTROLLED_DATA_EXCHANGE"
                        .to_string(),
            });
        }
        let _token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;
        let artifact =
            self.artifacts
                .get(&ctx.object_id)
                .ok_or_else(|| UsfError::ArtifactNotFound {
                    digest: ctx.object_id.clone(),
                })?;
        self.exchange_counter += 1;
        let mut record = ControlledDataExchangeRecord {
            schema_version: SCHEMA_FS_CONTROLLED_EXCHANGE_V1.to_string(),
            exchange_id: format!("exch-{:06}", self.exchange_counter),
            source_project_id: ctx.project_id.clone(),
            target_project_id: target_project_id.into(),
            execution_id: ctx.execution_id.clone(),
            object_id: ctx.object_id.clone(),
            policy_decision_id: decision.policy_decision_id.clone(),
            access_mode: FsAccessMode::ControlledDataExchange,
            content_digest: artifact.content_digest.clone(),
            created_at_utc: ctx.now_utc.clone(),
            expires_at_utc: decision.expires_at_utc.clone(),
            state: ControlledDataExchangeState::Created,
            record_digest: String::new(),
        };
        record.record_digest = record.compute_digest()?;
        record.validate()?;
        self.exchanges
            .insert(record.exchange_id.clone(), record.clone());
        Ok(record)
    }

    /// Anexa evidência em modo `WORM_PROTECTED` append-only (`fs.evidence.append`, `FS-I07`).
    #[allow(clippy::too_many_arguments)]
    pub fn append_worm_evidence(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        payload: &[u8],
    ) -> Result<ManagedEvidence, UsfError> {
        if ctx.operation != FsOperation::EvidenceAppend {
            return Err(UsfError::PolicyDenied {
                detail: "anexação de evidência exige operação fs.evidence.append".to_string(),
            });
        }
        let token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        if self.evidences.contains_key(&ctx.object_id) {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "evidência WORM '{}' já existe: sobrescrita é estritamente proibida (FS-I07)",
                    ctx.object_id
                ),
            });
        }

        let content_digest = sha256_digest(payload);
        let wal_key = format!("evidence/{}/{}", ctx.project_id, ctx.object_id);
        let stored_payload = BackendStoredPayload {
            object_id: ctx.object_id.clone(),
            project_id: ctx.project_id.clone(),
            content_digest: content_digest.clone(),
            payload_hex: hex::encode(payload),
        };
        self.backend
            .put_mediated(&token, decision, &wal_key, &stored_payload)?;

        let descriptor = FilesystemObjectDescriptor {
            schema_version: SCHEMA_FS_OBJECT_DESCRIPTOR_V1.to_string(),
            object_id: ctx.object_id.clone(),
            project_id: Some(ctx.project_id.clone()),
            is_authorized_global: false,
            owner_principal: ctx.principal_id.clone(),
            storage_class: FsStorageClass::WormProtected,
            retention_policy_id: "ret.evidence.worm.v1".to_string(),
            durability_class: FsDurabilityClass::ArchivalWorm,
            deletion_authority: "governance.worm.immutable".to_string(),
            recovery_policy_id: "rec.evidence.worm.v1".to_string(),
            integrity_algorithm: FsIntegrityAlgorithm::Sha256,
            content_digest: Some(content_digest.clone()),
            creation_execution_id: Some(ctx.execution_id.clone()),
            object_state: FsObjectState::WormProtected,
        };
        descriptor.validate()?;

        let managed = ManagedEvidence {
            descriptor,
            content_digest,
            wal_key,
        };
        self.evidences
            .insert(ctx.object_id.clone(), managed.clone());
        Ok(managed)
    }

    /// Avalia tentativa de escrita ou exclusão sobre um objeto existente.
    /// Bloqueia *fail-closed* mutação/exclusão comum sobre objetos `WORM_PROTECTED`,
    /// `EVIDENCE_APPEND_ONLY` e `DURABLE_IMMUTABLE` (`FS-I05`, `FS-I07`).
    pub fn mutate_or_delete_object(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
    ) -> Result<(), UsfError> {
        if !matches!(
            ctx.operation,
            FsOperation::ObjectWrite | FsOperation::ObjectDelete
        ) {
            return Err(UsfError::PolicyDenied {
                detail: "operação deve ser fs.object.write ou fs.object.delete".to_string(),
            });
        }
        let _token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        if let Some(ev) = self.evidences.get(&ctx.object_id) {
            if ev.descriptor.storage_class.is_immutable_or_worm() {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "operação '{}' bloqueada fail-closed sobre evidência WORM/append-only '{}' (FS-I07)",
                        ctx.operation.as_str(),
                        ctx.object_id
                    ),
                });
            }
        }
        if let Some(art) = self.artifacts.get(&ctx.object_id) {
            if art.descriptor.storage_class.is_immutable_or_worm() {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "operação '{}' bloqueada fail-closed sobre artefato imutável '{}' (FS-I05)",
                        ctx.operation.as_str(),
                        ctx.object_id
                    ),
                });
            }
        }
        Err(UsfError::ArtifactNotFound {
            digest: ctx.object_id.clone(),
        })
    }

    /// Executa coleta de lixo protegendo estritamente qualquer objeto em
    /// `EFFECT_UNKNOWN_QUARANTINED` ou `RECONCILIATION_REQUIRED` (`FS-I08`).
    pub fn run_garbage_collection(&mut self, candidate_object_ids: &[String]) -> GcReport {
        let mut collected = Vec::new();
        let mut protected = Vec::new();

        for obj_id in candidate_object_ids {
            let is_quarantined_in_journal = self
                .write_journal
                .values()
                .any(|entry| entry.object_id == *obj_id && entry.state.is_gc_protected());
            let is_quarantined_artifact = self.artifacts.get(obj_id).is_some_and(|a| {
                matches!(
                    a.descriptor.object_state,
                    FsObjectState::Quarantined | FsObjectState::ReconciliationRequired
                ) || a.publication_state == ArtifactPublicationState::Unknown
            });
            let is_worm = self.evidences.contains_key(obj_id);

            if is_quarantined_in_journal || is_quarantined_artifact || is_worm {
                protected.push(obj_id.clone());
            } else if self.artifacts.remove(obj_id).is_some() {
                collected.push(obj_id.clone());
            }
        }

        GcReport {
            collected_object_ids: collected,
            protected_quarantined_object_ids: protected,
        }
    }

    /// Cria objeto temporário sob `/usf/tmp/` vinculado a `execution_id` e `lease` (`FS-I10`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_temporary(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        lease_id: impl Into<String>,
        lease_expires_at: impl Into<String>,
        cleanup_policy_id: impl Into<String>,
    ) -> Result<TemporaryObjectMetadata, UsfError> {
        if ctx.operation != FsOperation::TemporaryCreate {
            return Err(UsfError::PolicyDenied {
                detail: "criação de temporário exige operação fs.temporary.create".to_string(),
            });
        }
        let _token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let meta = TemporaryObjectMetadata {
            schema_version: SCHEMA_FS_TEMPORARY_OBJECT_V1.to_string(),
            temporary_object_id: ctx.object_id.clone(),
            execution_id: ctx.execution_id.clone(),
            lease_id: lease_id.into(),
            lease_expires_at: lease_expires_at.into(),
            owner_principal: ctx.principal_id.clone(),
            creation_time: ctx.now_utc.clone(),
            last_renewal_time: ctx.now_utc.clone(),
            storage_class: FsStorageClass::Ephemeral,
            cleanup_policy_id: cleanup_policy_id.into(),
            reconciliation_state: TemporaryObjectState::Active,
        };
        meta.validate()?;
        self.temporaries
            .insert(meta.temporary_object_id.clone(), meta.clone());
        Ok(meta)
    }

    /// Renova o lease de um objeto temporário (`fs.temporary.renew_lease`).
    pub fn renew_temporary_lease(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        new_lease_expires_at: impl Into<String>,
    ) -> Result<TemporaryObjectMetadata, UsfError> {
        if ctx.operation != FsOperation::TemporaryRenewLease {
            return Err(UsfError::PolicyDenied {
                detail: "renovação de lease exige operação fs.temporary.renew_lease".to_string(),
            });
        }
        let _token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let meta =
            self.temporaries
                .get_mut(&ctx.object_id)
                .ok_or_else(|| UsfError::ArtifactNotFound {
                    digest: ctx.object_id.clone(),
                })?;
        if meta.execution_id != ctx.execution_id {
            return Err(UsfError::PolicyDenied {
                detail: "renovação de lease negada: execution_id divergente (FS-I10)".to_string(),
            });
        }
        meta.lease_expires_at = new_lease_expires_at.into();
        meta.last_renewal_time = ctx.now_utc.clone();
        if meta.reconciliation_state == TemporaryObjectState::LeaseExpired {
            meta.reconciliation_state = meta
                .reconciliation_state
                .transition(TemporaryObjectState::Active)?;
        }
        meta.validate()?;
        Ok(meta.clone())
    }

    /// Coloca um objeto temporário em estado `QUARANTINED`, tornando-o imune à limpeza automática.
    pub fn quarantine_temporary(&mut self, temporary_object_id: &str) -> Result<(), UsfError> {
        let meta = self
            .temporaries
            .get_mut(temporary_object_id)
            .ok_or_else(|| UsfError::ArtifactNotFound {
                digest: temporary_object_id.to_string(),
            })?;
        meta.reconciliation_state = meta
            .reconciliation_state
            .transition(TemporaryObjectState::Quarantined)?;
        Ok(())
    }

    /// Executa limpeza segura de `/usf/tmp/` baseada exclusivamente em `(execution_id, lease)`
    /// — nunca apenas em PID — preservando temporários com lease ativo, de outras execuções
    /// ou em quarentena (`FS-I10`).
    pub fn cleanup_temporaries(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        target_execution_id: &str,
    ) -> Result<TemporaryCleanupReport, UsfError> {
        if ctx.operation != FsOperation::TemporaryCleanup {
            return Err(UsfError::PolicyDenied {
                detail: "limpeza de temporários exige operação fs.temporary.cleanup".to_string(),
            });
        }
        let _token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let now_ts = parse_utc_timestamp(&ctx.now_utc)?;
        let mut cleaned = Vec::new();
        let mut preserved = Vec::new();

        for (id, meta) in &mut self.temporaries {
            let same_execution = meta.execution_id == target_execution_id;
            let lease_expired = parse_utc_timestamp(&meta.lease_expires_at)? <= now_ts;
            let protected_state = matches!(
                meta.reconciliation_state,
                TemporaryObjectState::Quarantined | TemporaryObjectState::ReconciliationRequired
            );

            if same_execution && lease_expired && !protected_state {
                if meta.reconciliation_state == TemporaryObjectState::Active {
                    meta.reconciliation_state = meta
                        .reconciliation_state
                        .transition(TemporaryObjectState::LeaseExpired)?;
                }
                if meta.reconciliation_state == TemporaryObjectState::LeaseExpired {
                    meta.reconciliation_state = meta
                        .reconciliation_state
                        .transition(TemporaryObjectState::CleanupPending)?;
                }
                if meta.reconciliation_state == TemporaryObjectState::CleanupPending {
                    meta.reconciliation_state = meta
                        .reconciliation_state
                        .transition(TemporaryObjectState::Cleaned)?;
                }
                cleaned.push(id.clone());
            } else {
                preserved.push(id.clone());
            }
        }

        Ok(TemporaryCleanupReport {
            cleaned_temporary_ids: cleaned,
            preserved_temporary_ids: preserved,
        })
    }

    /// Reconcilia uma escrita incerta (`fs.recovery.reconcile`) por `(idempotency_key, object_id)`.
    ///
    /// - Se o backend confirmou o efeito com `content_digest` íntegro: promove
    ///   `EFFECT_UNKNOWN_QUARANTINED -> EFFECT_CONFIRMED -> RESULT_DURABLE` e
    ///   `ArtifactPublicationState::Unknown -> Published`, emitindo evidência `PASS`.
    /// - Se o efeito permanece incerto ou divergente: preserva `RECONCILIATION_REQUIRED`
    ///   sem apagar a incerteza, emitindo evidência `INCONCLUSIVE` (`FS-I11`).
    pub fn reconcile_write(
        &mut self,
        policy_engine: &PolicyEngine,
        broker: &ExecutionBroker,
        isolation_profile: &ExecutionIsolationProfile,
        decision: &FilesystemPolicyDecision,
        ctx: &FsAccessContext,
        idempotency_key: &str,
    ) -> Result<ReconcileOutcome, UsfError> {
        if ctx.operation != FsOperation::RecoveryReconcile {
            return Err(UsfError::PolicyDenied {
                detail: "reconciliação exige operação fs.recovery.reconcile".to_string(),
            });
        }
        let token =
            self.authorize_operation(policy_engine, broker, isolation_profile, decision, ctx)?;

        let key = (idempotency_key.to_string(), ctx.object_id.clone());
        let journal = self
            .write_journal
            .get(&key)
            .ok_or_else(|| UsfError::ArtifactNotFound {
                digest: format!("{idempotency_key}:{}", ctx.object_id),
            })?
            .clone();

        let backend_entry =
            self.backend
                .inspect_for_reconcile(&token, decision, &journal.wal_key)?;

        let confirmed_match = match backend_entry {
            Some(stored) => {
                if let Ok(bytes) = hex::decode(&stored.payload_hex) {
                    sha256_digest(&bytes) == journal.expected_content_digest
                        && stored.content_digest == journal.expected_content_digest
                } else {
                    false
                }
            }
            None => false,
        };

        let journal_mut = self
            .write_journal
            .get_mut(&key)
            .expect("entrada do diário verificada acima");

        if confirmed_match {
            journal_mut.state = journal_mut
                .state
                .transition(WriteLifecycleState::EffectConfirmed)?;
            journal_mut.history.push(journal_mut.state);
            journal_mut.state = journal_mut
                .state
                .transition(WriteLifecycleState::ResultDurable)?;
            journal_mut.history.push(journal_mut.state);

            let pub_state = if let Some(art) = self.artifacts.get_mut(&ctx.object_id) {
                art.publication_state = ArtifactPublicationState::Published;
                art.descriptor.object_state = FsObjectState::PublishedImmutable;
                Some(art.publication_state)
            } else {
                None
            };

            let evidence = FsConformanceEvidence::build(
                format!("ev-reconcile-{}", ctx.object_id),
                "FS-REC-001",
                vec!["FS-I11".to_string(), "FS-I06".to_string()],
                &ctx.object_id,
                &ctx.execution_id,
                EvidenceVerdict::Pass,
                &ctx.now_utc,
                format!(
                    "reconciliação confirmou integridade SHA-256 ({}) no backend LAB-12 e promoveu para RESULT_DURABLE",
                    journal_mut.expected_content_digest
                ),
            )?;

            Ok(ReconcileOutcome {
                final_write_state: journal_mut.state,
                publication_state: pub_state,
                evidence,
            })
        } else {
            // Preserva incerteza em RECONCILIATION_REQUIRED sem apagar quarentena
            if journal_mut.state != WriteLifecycleState::ReconciliationRequired {
                journal_mut.state = journal_mut
                    .state
                    .transition(WriteLifecycleState::ReconciliationRequired)?;
                journal_mut.history.push(journal_mut.state);
            }
            let pub_state = if let Some(art) = self.artifacts.get_mut(&ctx.object_id) {
                art.descriptor.object_state = FsObjectState::ReconciliationRequired;
                Some(art.publication_state)
            } else {
                None
            };

            let evidence = FsConformanceEvidence::build(
                format!("ev-reconcile-uncertain-{}", ctx.object_id),
                "FS-REC-001",
                vec!["FS-I11".to_string(), "FS-I08".to_string()],
                &ctx.object_id,
                &ctx.execution_id,
                EvidenceVerdict::Inconclusive,
                &ctx.now_utc,
                "efeito não confirmado no backend LAB-12: incerteza preservada em RECONCILIATION_REQUIRED"
                    .to_string(),
            )?;

            Ok(ReconcileOutcome {
                final_write_state: journal_mut.state,
                publication_state: pub_state,
                evidence,
            })
        }
    }
}

fn validate_resource_scope(
    scope: &str,
    project_id: &str,
    execution_id: &str,
    operation: FsOperation,
    access_mode: FsAccessMode,
) -> Result<(), UsfError> {
    if !scope.starts_with("/usf/")
        || scope.contains("..")
        || scope.contains('\\')
        || scope.contains('\0')
        || scope.contains("//")
    {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "resource_scope inválido ou tentativa de escape rejeitada fail-closed: '{scope}' (FS-I04)"
            ),
        });
    }

    match operation {
        FsOperation::TemporaryCreate
        | FsOperation::TemporaryRenewLease
        | FsOperation::TemporaryCleanup => {
            let expected_tmp = format!("/usf/tmp/{execution_id}");
            if scope != expected_tmp && !scope.starts_with(&format!("{expected_tmp}/")) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "escopo temporário '{scope}' fora do prefixo '{expected_tmp}' (FS-I10)"
                    ),
                });
            }
        }
        FsOperation::EvidenceAppend
        | FsOperation::EvidenceResolve
        | FsOperation::EvidenceRetentionEvaluate => {
            let expected_ev = format!("/usf/evidence/{project_id}");
            if scope != expected_ev && !scope.starts_with(&format!("{expected_ev}/")) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "escopo de evidência '{scope}' fora do projeto '{project_id}' (FS-I04)"
                    ),
                });
            }
        }
        FsOperation::ExchangeCreate | FsOperation::ExchangeCommit | FsOperation::ExchangeCancel => {
            let expected_ex = format!("/usf/exchange/{project_id}");
            if scope != expected_ex && !scope.starts_with(&format!("{expected_ex}/")) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "escopo de intercâmbio '{scope}' fora do prefixo '{expected_ex}'"
                    ),
                });
            }
        }
        _ => {
            let expected_proj = format!("/usf/projects/{project_id}");
            let expected_ex = format!("/usf/exchange/{project_id}");
            let in_project =
                scope == expected_proj || scope.starts_with(&format!("{expected_proj}/"));
            let in_exchange = access_mode == FsAccessMode::ControlledDataExchange
                && (scope == expected_ex || scope.starts_with(&format!("{expected_ex}/")));
            if !in_project && !in_exchange {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "escopo '{scope}' viola isolamento do projeto '{project_id}' (FS-I04)"
                    ),
                });
            }
        }
    }
    Ok(())
}
