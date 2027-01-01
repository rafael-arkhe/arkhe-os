use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_runtime_client::{
    ArkheRuntimeClient, ProposedWork, RuntimeClientError, RuntimeCredentialProvider, WorkIntentType,
};
use arkhe_usf::contracts::{
    compute_aos_intent_k_idem, AgiProtocolDispatchEnvelope, IdentityLifecycleState,
    USF_FREEZE_GATE_CODE,
};
use arkhe_usf::execution_broker::ExecutionBroker;
use serde_json::{json, Value};

use crate::guarded_effect_adapter::{
    ClassifiedEffectDispatch, EffectProtectionClass, ExecutionBrokerEffectAdapter,
    GuardedExternalEffectAdapter, GuardedExternalEffectBundle, GuardedExternalEffectError,
};
use crate::rpc::{validate_submit_work_p9_tau, SubmitWorkArgs, TauEpistemicLabel};
use crate::server::{McpServer, ValidatedAdapterManifest};

/// Timeout padrão aplicado às chamadas HTTP para o `arkhe-runtime`.
pub const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Erro estruturado da submissão de trabalho no `RuntimeHttpClient`, separando
/// bloqueios *fail-closed* de ausência de envelope `AgiProtocolDispatchEnvelope`
/// e do [`GuardedExternalEffectAdapter`] de falhas HTTP/RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SubmitWorkDispatchError {
    /// `AgiProtocolDispatchEnvelope` ausente na submissão de efeito externo protegido
    /// (`P10 -> P8 -> P7-HLC -> P6`); bloqueio *fail-closed* sem síntese de envelope.
    MissingAgiProtocolEnvelope {
        detail: String,
    },
    GuardedDispatchDenied(GuardedExternalEffectError),
    RuntimeRequestFailed(String),
}

impl fmt::Display for SubmitWorkDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingAgiProtocolEnvelope { detail } => {
                write!(f, "FAIL_CLOSED [MISSING_AGI_PROTOCOL_ENVELOPE]: {detail}")
            }
            Self::GuardedDispatchDenied(err) => fmt::Display::fmt(err, f),
            Self::RuntimeRequestFailed(msg) => f.write_str(msg),
        }
    }
}

/// Adaptador assíncrono de `arkhe-ai-mcp` sobre o SDK canônico [`ArkheRuntimeClient`],
/// acoplado ao [`GuardedExternalEffectAdapter`] para despacho guardado de efeitos externos.
#[derive(Debug, Clone)]
pub struct RuntimeHttpClient {
    base_url: String,
    sdk: ArkheRuntimeClient,
    adapter_manifest: Arc<ValidatedAdapterManifest>,
    guarded_effect_adapter: Arc<dyn GuardedExternalEffectAdapter>,
}

impl RuntimeHttpClient {
    /// Constrói o cliente HTTP do `arkhe-runtime` com timeout padrão em modo fail-closed.
    pub fn try_new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, RuntimeClientError> {
        Self::try_with_timeout(base_url, bearer_token, DEFAULT_RUNTIME_TIMEOUT)
    }

    /// Constrói o cliente HTTP do `arkhe-runtime` com timeout explícito em modo fail-closed.
    pub fn try_with_timeout(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeClientError> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let credentials = match bearer_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
        {
            Some(tok) => RuntimeCredentialProvider::static_bearer(tok),
            None => RuntimeCredentialProvider::None,
        };
        let sdk = ArkheRuntimeClient::with_credentials_and_timeout(
            base.clone(),
            credentials,
            "arkhe-ai-mcp",
            timeout,
        )?;
        Ok(Self {
            base_url: base,
            sdk,
            adapter_manifest: McpServer::embedded_manifest_arc(),
            guarded_effect_adapter: Arc::new(
                ExecutionBrokerEffectAdapter::new_default_fail_closed_on_envelope(),
            ),
        })
    }

    /// Constrói o cliente autenticado por HMAC-SHA256 delegado (`v1.<b64>.<sig>`).
    pub fn from_delegated_hmac(
        base_url: impl Into<String>,
        delegation_key: Vec<u8>,
        actor: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let provider = RuntimeCredentialProvider::signed_delegation(delegation_key)?;
        let sdk = ArkheRuntimeClient::with_credentials_and_timeout(
            base.clone(),
            provider,
            actor,
            DEFAULT_RUNTIME_TIMEOUT,
        )?;
        Ok(Self {
            base_url: base,
            sdk,
            adapter_manifest: McpServer::embedded_manifest_arc(),
            guarded_effect_adapter: Arc::new(
                ExecutionBrokerEffectAdapter::new_default_fail_closed_on_envelope(),
            ),
        })
    }

    /// Constrói o cliente a partir das variáveis de ambiente em modo fail-closed,
    /// retornando `Ok(None)` apenas quando `ARKHE_RUNTIME_URL` estiver ausente ou vazia.
    ///
    /// Quando `ARKHE_RUNTIME_DELEGATION_KEY` está definida no ambiente, qualquer falha de
    /// validação da chave ou da URL retorna `Err` imediatamente, sem downgrade para
    /// `ARKHE_RUNTIME_TOKEN` nem para chamadas anônimas.
    pub fn try_from_env() -> Result<Option<Self>, RuntimeClientError> {
        let base_url = match std::env::var("ARKHE_RUNTIME_URL") {
            Ok(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    return Ok(None);
                }
                trimmed
            }
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(RuntimeClientError::InvalidBaseUrl);
            }
        };
        match std::env::var("ARKHE_RUNTIME_DELEGATION_KEY") {
            Ok(key) => {
                let actor = std::env::var("ARKHE_RUNTIME_ACTOR")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "arkhe-ai-mcp".to_string());
                return Self::from_delegated_hmac(base_url, key.into_bytes(), actor).map(Some);
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(RuntimeClientError::CredentialError(
                    "FAIL_CLOSED: ARKHE_RUNTIME_DELEGATION_KEY contém UTF-8 inválido".to_string(),
                ));
            }
            Err(std::env::VarError::NotPresent) => {}
        }
        let token = match std::env::var("ARKHE_RUNTIME_TOKEN") {
            Ok(raw) => Some(raw),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(RuntimeClientError::CredentialError(
                    "FAIL_CLOSED: ARKHE_RUNTIME_TOKEN contém UTF-8 inválido".to_string(),
                ));
            }
        };
        Self::try_new(base_url, token).map(Some)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Associa o `ValidatedAdapterManifest` carregado no boot a este cliente runtime.
    #[must_use]
    pub fn with_adapter_manifest(mut self, manifest: ValidatedAdapterManifest) -> Self {
        self.adapter_manifest = Arc::new(manifest);
        self
    }

    pub(crate) fn set_adapter_manifest_arc(&mut self, manifest: Arc<ValidatedAdapterManifest>) {
        self.adapter_manifest = manifest;
    }

    pub(crate) fn adapter_manifest_arc(&self) -> Arc<ValidatedAdapterManifest> {
        Arc::clone(&self.adapter_manifest)
    }

    /// Retorna o manifesto `AdapterManifest v0.2` validado no boot associado a este cliente.
    #[must_use]
    pub fn adapter_manifest(&self) -> &ValidatedAdapterManifest {
        self.adapter_manifest.as_ref()
    }

    /// Retorna o `manifest_id` canônico do manifesto ativo no boot.
    #[must_use]
    pub fn active_manifest_id(&self) -> &str {
        self.adapter_manifest.manifest_id()
    }

    /// Associa um [`GuardedExternalEffectAdapter`] explícito ao cliente runtime para
    /// enforçar despacho guardado via `ExecutionBroker::dispatch_external_effect_guarded`
    /// antes da emissão RPC ao `arkhe-runtime`.
    #[must_use]
    pub fn with_guarded_effect_adapter(
        mut self,
        adapter: Arc<dyn GuardedExternalEffectAdapter>,
    ) -> Self {
        self.guarded_effect_adapter = adapter;
        self
    }

    /// Associa um [`ExecutionBroker`] da `arkhe-usf` em modo estrito (*fail-closed*),
    /// exigindo `AgiProtocolDispatchEnvelope` válido em todas as chamadas `arkhe_submit_work`.
    #[must_use]
    pub fn with_execution_broker(self, broker: Arc<ExecutionBroker>) -> Self {
        self.with_guarded_effect_adapter(Arc::new(ExecutionBrokerEffectAdapter::new(broker)))
    }

    /// Retorna o [`GuardedExternalEffectAdapter`] ativo neste cliente runtime.
    #[must_use]
    pub fn guarded_effect_adapter(&self) -> &Arc<dyn GuardedExternalEffectAdapter> {
        &self.guarded_effect_adapter
    }

    /// Consulta `GET /health` no `arkhe-runtime` via SDK canônico.
    pub async fn check_health(&self) -> Value {
        let url = format!("{}/health", self.base_url);
        match self.sdk.health().await {
            Ok(body) => json!({
                "configured": true,
                "reachable": true,
                "endpoint": url,
                "http_status": 200,
                "body": body,
            }),
            Err(RuntimeClientError::HttpStatus { status, body }) => {
                let parsed = serde_json::from_str::<Value>(&body).unwrap_or(Value::String(body));
                json!({
                    "configured": true,
                    "reachable": false,
                    "endpoint": url,
                    "http_status": status,
                    "error_code": "ARKHE_RUNTIME_HTTP_ERROR",
                    "body": parsed,
                })
            }
            Err(err) => json!({
                "configured": true,
                "reachable": false,
                "endpoint": url,
                "error_code": "ARKHE_RUNTIME_UNREACHABLE",
                "error": err.to_string(),
            }),
        }
    }

    /// Submete trabalho governado (`ProposedWork`) para `POST /v1/work` via SDK canônico.
    ///
    /// O ator usado na assinatura do token HMAC delegado é sempre fixado na identidade
    /// configurada do serviço (`self.sdk.default_actor()`, definida via `ARKHE_RUNTIME_ACTOR`),
    /// impedindo override arbitrário por `requested_by` no payload MCP.
    pub async fn submit_work_from_args(&self, args: &Value) -> Result<Value, String> {
        let parsed: SubmitWorkArgs = serde_json::from_value(args.clone())
            .map_err(|e| format!("argumentos inválidos para arkhe_submit_work: {e}"))?;
        self.submit_work_from_parsed(&parsed, args)
            .await
            .map_err(|err| err.to_string())
    }

    pub(crate) async fn submit_work_from_parsed(
        &self,
        parsed: &SubmitWorkArgs,
        raw_args: &Value,
    ) -> Result<Value, SubmitWorkDispatchError> {
        let active_manifest_id = self.active_manifest_id();
        let label = validate_submit_work_p9_tau(parsed, raw_args, active_manifest_id)
            .map_err(|err| SubmitWorkDispatchError::RuntimeRequestFailed(err.to_string()))?;
        parsed
            .validate_tau_discipline()
            .map_err(SubmitWorkDispatchError::RuntimeRequestFailed)?;
        let actor = self.sdk.default_actor();
        let guarded_envelope = parsed
            .guarded_effect
            .as_ref()
            .and_then(|bundle| bundle.envelope.as_ref());
        let caller_envelope = match (parsed.agi_protocol_envelope.as_ref(), guarded_envelope) {
            (Some(top_level), Some(from_bundle)) => {
                if top_level != from_bundle {
                    return Err(SubmitWorkDispatchError::GuardedDispatchDenied(
                        GuardedExternalEffectError::BrokerDenied {
                            detail: "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: agi_protocol_envelope diverge do envelope em guarded_effect".to_string(),
                        },
                    ));
                }
                validate_caller_agi_protocol_envelope(top_level).map_err(|detail| {
                    SubmitWorkDispatchError::GuardedDispatchDenied(
                        GuardedExternalEffectError::BrokerDenied { detail },
                    )
                })?;
                Some(top_level.clone())
            }
            (Some(envelope), None) => {
                validate_caller_agi_protocol_envelope(envelope).map_err(|detail| {
                    SubmitWorkDispatchError::GuardedDispatchDenied(
                        GuardedExternalEffectError::BrokerDenied { detail },
                    )
                })?;
                Some(envelope.clone())
            }
            (None, Some(envelope)) => {
                validate_caller_agi_protocol_envelope(envelope).map_err(|detail| {
                    SubmitWorkDispatchError::GuardedDispatchDenied(
                        GuardedExternalEffectError::BrokerDenied { detail },
                    )
                })?;
                None
            }
            (None, None) => None,
        };

        let (mut forwarded, protection_class) = if let Some(proposed) =
            parsed.proposed_work.as_ref().filter(|v| v.is_object())
        {
            let payload = proposed.clone();
            let class = EffectProtectionClass::classify_payload(&payload);
            (payload, class)
        } else if parsed.intent.is_some() {
            let payload = raw_args.clone();
            let class = EffectProtectionClass::classify_payload(&payload);
            (payload, class)
        } else {
            let prompt = parsed
                .prompt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SubmitWorkDispatchError::RuntimeRequestFailed(
                        "parâmetro obrigatório ausente: `prompt` ou `proposed_work`".to_string(),
                    )
                })?;
            let class = EffectProtectionClass::classify_capability(parsed.capability.as_deref());
            let capability = parsed.capability.as_deref().unwrap_or("submit_work");
            let requested_by = parsed
                .requested_by
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(actor);
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let mut work =
                ProposedWork::from_prompt(requested_by, prompt, capability, None, now_secs);
            if capability.trim().eq_ignore_ascii_case("text_generation") {
                work.intent.intent_type = WorkIntentType::DraftDocument;
            }
            // Disciplina epistêmica τ / P10: nunca fabricar telemetria sintética (sobrescreve o
            // default de ProposedWork::from_prompt com None quando o chamador omitir telemetry)
            // e propaga explicitamente o selo τ validado junto do `adapter_manifest_id` ativo.
            work.telemetry = parsed.telemetry.clone();
            if let Some(record) = work.worker_record.as_mut() {
                record.confidence_bps = None;
                let telemetry_context = if work.telemetry.is_some() {
                    "telemetria declarada pelo chamador via arkhe-ai-mcp sem atestação criptográfica do host"
                } else {
                    "telemetria de host ausente; proposta submetida via arkhe-ai-mcp sem síntese de métricas"
                };
                record.uncertainty_note = Some(format!(
                    "tau={label}; adapter_manifest_id={active_manifest_id}; {telemetry_context}"
                ));
            }

            let payload = serde_json::to_value(&work).map_err(|e| {
                SubmitWorkDispatchError::RuntimeRequestFailed(format!(
                    "falha ao serializar ProposedWork para POST /v1/work: {e}"
                ))
            })?;
            (payload, class)
        };

        if protection_class.requires_authentic_envelope()
            && caller_envelope.is_none()
            && guarded_envelope.is_none()
        {
            return Err(SubmitWorkDispatchError::MissingAgiProtocolEnvelope {
                detail: "efeito externo protegido rejeitado fail-closed: `agi_protocol_envelope` explícito e autenticado (P8 -> P7-HLC -> P6) ausente; síntese sintética proibida".to_string(),
            });
        }

        attach_epistemic_metadata(&mut forwarded, label, active_manifest_id);
        attach_effect_protection_metadata(&mut forwarded, protection_class);
        if let Some(envelope) = caller_envelope.as_ref() {
            attach_agi_protocol_envelope(&mut forwarded, envelope)
                .map_err(SubmitWorkDispatchError::RuntimeRequestFailed)?;
        }
        self.dispatch_work_via_guarded_adapter(
            actor,
            &mut forwarded,
            protection_class,
            parsed.guarded_effect.as_ref(),
        )
        .await
    }

    async fn dispatch_work_via_guarded_adapter(
        &self,
        actor: &str,
        forwarded: &mut Value,
        protection_class: EffectProtectionClass,
        guarded_effect: Option<&GuardedExternalEffectBundle>,
    ) -> Result<Value, SubmitWorkDispatchError> {
        if let Some(obj) = forwarded.as_object_mut() {
            obj.remove("guarded_effect");
        }

        let plan = ClassifiedEffectDispatch::try_from_class(protection_class, guarded_effect)
            .map_err(SubmitWorkDispatchError::GuardedDispatchDenied)?;

        match plan {
            ClassifiedEffectDispatch::ProtectedExternalEffect(request) => {
                let payload_bytes = serde_json::to_vec(forwarded).map_err(|e| {
                    SubmitWorkDispatchError::RuntimeRequestFailed(format!(
                        "falha ao serializar payload para despacho guardado USF: {e}"
                    ))
                })?;
                let guarded = self
                    .guarded_effect_adapter
                    .dispatch_protected_external_effect(request, &payload_bytes)
                    .map_err(SubmitWorkDispatchError::GuardedDispatchDenied)?;

                if forwarded.get("agi_protocol_envelope").is_none() {
                    attach_agi_protocol_envelope(forwarded, request.envelope)
                        .map_err(SubmitWorkDispatchError::RuntimeRequestFailed)?;
                }
                if let Some(obj) = forwarded.as_object_mut() {
                    obj.insert(
                        "usf_guarded_dispatch".to_string(),
                        json!({
                            "execution_id": guarded.outcome.execution_id,
                            "decision_id": guarded.reservation.decision_id,
                            "use_sequence_token": guarded.reservation.use_sequence_token,
                            "output_digest": guarded.outcome.output_digest,
                            "freeze_gate": USF_FREEZE_GATE_CODE,
                        }),
                    );
                }
            }
            ClassifiedEffectDispatch::ReadOnlyObservational => {
                // Caminho estritamente observacional (allowlist fechada): trafega sem
                // envelope sintético e explicitamente marcado como não-efeito.
            }
        }

        self.sdk
            .submit_work_value_for_actor(actor, forwarded)
            .await
            .map_err(|e| {
                SubmitWorkDispatchError::RuntimeRequestFailed(format!("POST /v1/work falhou: {e}"))
            })
    }

    /// Consulta `GET /v1/evidence/{digest}` no `arkhe-runtime` via SDK canônico.
    pub async fn get_evidence(&self, digest: &str) -> Result<Value, String> {
        let trimmed = digest.trim().to_ascii_lowercase();
        if !is_valid_hex64(&trimmed) {
            return Err(
                "digest inválido: esperado hash BLAKE3 hexadecimal de 64 caracteres".to_string(),
            );
        }
        match self
            .sdk
            .get_evidence_value_for_actor(self.sdk.default_actor(), &trimmed)
            .await
        {
            Ok(envelope) => Ok(json!({
                "configured": true,
                "found": true,
                "digest": trimmed,
                "http_status": 200,
                "envelope": envelope,
            })),
            Err(RuntimeClientError::HttpStatus { status: 404, .. }) => Ok(json!({
                "configured": true,
                "found": false,
                "digest": trimmed,
                "http_status": 404,
            })),
            Err(RuntimeClientError::HttpStatus { status, body }) => Err(format!(
                "arkhe-runtime retornou HTTP {status} para /v1/evidence/{trimmed}: {body}"
            )),
            Err(err) => Err(format!(
                "falha ao consultar arkhe-runtime em {}/v1/evidence/{trimmed}: {err}",
                self.base_url
            )),
        }
    }

    /// Consulta somente leitura do snapshot observacional ACAL em `GET /v1/acal/snapshot`
    /// delegando exclusivamente ao SDK canônico [`ArkheRuntimeClient::get_acal_snapshot`].
    pub async fn get_acal_snapshot(&self) -> Result<Value, Value> {
        match self.sdk.get_acal_snapshot().await {
            Ok(snapshot) => {
                let tau_status = snapshot
                    .last_tau_label
                    .clone()
                    .or_else(|| {
                        snapshot
                            .last_report
                            .as_ref()
                            .map(|r| r.tau_status.as_str().to_string())
                    })
                    .unwrap_or_else(|| "NÃO ENCONTRADO".to_string());
                Ok(json!({
                    "configured": true,
                    "reachable": true,
                    "tau_status": tau_status,
                    "monitoring_authority": snapshot.monitoring_authority,
                    "snapshot": snapshot,
                }))
            }
            Err(RuntimeClientError::InvalidResponse(reason)) => Err(json!({
                "configured": true,
                "reachable": false,
                "tau_status": "INCONCLUSIVO",
                "epistemic_state": "INDETERMINADO",
                "error_code": "ACAL_SNAPSHOT_INVALID_PAYLOAD",
                "error": format!("payload ACAL inválido do arkhe-runtime: {reason}"),
            })),
            Err(err) => Err(json!({
                "configured": true,
                "reachable": false,
                "tau_status": "INCONCLUSIVO",
                "epistemic_state": "INDETERMINADO",
                "error_code": "ACAL_SNAPSHOT_UNAVAILABLE",
                "error": format!("falha ao consultar GET /v1/acal/snapshot no arkhe-runtime: {err}"),
            })),
        }
    }
}

fn attach_epistemic_metadata(
    payload: &mut Value,
    label: TauEpistemicLabel,
    active_manifest_id: &str,
) {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "tau_epistemic_label".to_string(),
            Value::String(label.as_str().to_string()),
        );
        obj.insert(
            "adapter_manifest_id".to_string(),
            Value::String(active_manifest_id.to_string()),
        );
    }
}

fn attach_effect_protection_metadata(payload: &mut Value, class: EffectProtectionClass) {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "effect_protection_class".to_string(),
            Value::String(class.as_str().to_string()),
        );
        obj.insert("non_effect".to_string(), Value::Bool(class.is_non_effect()));
    }
}

fn validate_caller_agi_protocol_envelope(
    envelope: &AgiProtocolDispatchEnvelope,
) -> Result<(), String> {
    if envelope.freeze_gate != USF_FREEZE_GATE_CODE {
        return Err(format!(
            "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: freeze_gate deve ser `{USF_FREEZE_GATE_CODE}`"
        ));
    }
    if envelope.identity_binding.binding_lifecycle_state != IdentityLifecycleState::VerifiedInScope
        || envelope.identity_binding.grants_arkhe_authority
        || envelope.identity_binding.authority_token_ref.is_none()
        || envelope.identity_binding.binding_scope.is_none()
    {
        return Err(
            "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: AosIdentityBindingRecord deve estar em VERIFIED_IN_SCOPE com escopo fechado e grants_arkhe_authority=false"
                .to_string(),
        );
    }
    if envelope.causality.trace_correlation_implies_causal_order
        || envelope.causality.causal_parent_event_ids.is_empty()
        || envelope
            .causality
            .causal_frontier_ref
            .frontier_digest
            .trim()
            .is_empty()
    {
        return Err(
            "FAIL_CLOSED [CAUSAL_FRONTIER_BROKEN]: AosCausalityRecord inválido (HLC/fronteira causal ausente ou trace_correlation_implies_causal_order=true)"
                .to_string(),
        );
    }
    if envelope.intent.fencing_guard.generation_epoch == 0
        || envelope.intent.fencing_guard.allow_stale_generation
        || !envelope.intent.outbox_record.durable_fsync_confirmed
        || envelope.intent.redefines_effect_states
    {
        return Err(
            "FAIL_CLOSED [INTENT_FENCE_STALE]: AosIntentRecord viola generation fencing ou durabilidade do outbox"
                .to_string(),
        );
    }
    let expected_k_idem = compute_aos_intent_k_idem(
        &envelope.intent.k_idem.intent_id,
        &envelope.intent.k_idem.lineage_id,
        &envelope.intent.k_idem.target_resource_id,
        &envelope.intent.k_idem.target_action_id,
        &envelope.intent.k_idem.destination_id,
    )
    .map_err(|e| format!("FAIL_CLOSED [INTENT_FENCE_STALE]: falha ao verificar K_idem: {e}"))?;
    if envelope.intent.k_idem.k_idem_digest != expected_k_idem {
        return Err(
            "FAIL_CLOSED [INTENT_FENCE_STALE]: K_idem divergente no AosIntentRecord".to_string(),
        );
    }
    Ok(())
}

fn attach_agi_protocol_envelope(
    payload: &mut Value,
    envelope: &AgiProtocolDispatchEnvelope,
) -> Result<(), String> {
    let encoded = serde_json::to_value(envelope).map_err(|e| {
        format!("FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: falha ao serializar AgiProtocolDispatchEnvelope: {e}")
    })?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("agi_protocol_envelope".to_string(), encoded);
    }
    Ok(())
}

fn is_valid_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
pub(crate) fn env_test_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) struct EnvGuard {
    saved: Vec<(String, Option<String>)>,
}

#[cfg(test)]
impl EnvGuard {
    pub(crate) fn set(vars: &[(&str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for (key, value) in vars {
            saved.push(((*key).to_string(), std::env::var(key).ok()));
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self { saved }
    }
}

#[cfg(test)]
impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, prev) in self.saved.iter().rev() {
            match prev {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_with_timeout_rejects_disallowed_egress_url_without_loopback_fallback() {
        let err = RuntimeHttpClient::try_with_timeout(
            "http://10.0.0.5:8080",
            Some("tok".into()),
            DEFAULT_RUNTIME_TIMEOUT,
        )
        .expect_err(
            "URL HTTP fora de loopback deve falhar fechado sem fallback para 127.0.0.1:8080",
        );
        assert!(
            matches!(err, RuntimeClientError::EgressPolicyViolation(_)),
            "esperado RuntimeClientError::EgressPolicyViolation, obtido: {err:?}"
        );
    }

    #[test]
    fn try_from_env_rejects_blank_delegation_key_without_downgrade() {
        let _lock = env_test_lock();
        let _guard = EnvGuard::set(&[
            ("ARKHE_RUNTIME_URL", Some("http://127.0.0.1:8080")),
            ("ARKHE_RUNTIME_DELEGATION_KEY", Some("   ")),
            ("ARKHE_RUNTIME_TOKEN", Some("fallback-bearer-token")),
            ("ARKHE_RUNTIME_ACTOR", None),
        ]);

        let err = RuntimeHttpClient::try_from_env()
            .expect_err("ARKHE_RUNTIME_DELEGATION_KEY em branco deve falhar fechado sem downgrade");
        assert!(
            matches!(err, RuntimeClientError::CredentialError(_)),
            "esperado RuntimeClientError::CredentialError, obtido: {err:?}"
        );
    }

    #[test]
    fn try_from_env_rejects_invalid_url_with_hmac_key_without_downgrade() {
        let _lock = env_test_lock();
        let _guard = EnvGuard::set(&[
            ("ARKHE_RUNTIME_URL", Some("http://10.0.0.5:8080")),
            (
                "ARKHE_RUNTIME_DELEGATION_KEY",
                Some("chave-hmac-valida-para-teste-fail-closed"),
            ),
            ("ARKHE_RUNTIME_TOKEN", Some("fallback-bearer-token")),
            ("ARKHE_RUNTIME_ACTOR", Some("arkhe-mcp-test")),
        ]);

        let err = RuntimeHttpClient::try_from_env()
            .expect_err("URL inválida com chave HMAC definida deve falhar fechado sem downgrade");
        assert!(
            matches!(err, RuntimeClientError::EgressPolicyViolation(_)),
            "esperado RuntimeClientError::EgressPolicyViolation, obtido: {err:?}"
        );
    }

    #[tokio::test]
    async fn submit_work_readonly_observational_omits_fabricated_envelope_and_marks_non_effect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let content_len = headers
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if buf.len() >= header_end + 4 + content_len {
                        let body = buf[header_end + 4..header_end + 4 + content_len].to_vec();
                        let resp_body = r#"{"ok":true,"status":"admitted"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        socket.write_all(resp.as_bytes()).await.unwrap();
                        return body;
                    }
                }
            }
            Vec::new()
        });

        let client = RuntimeHttpClient::try_new(
            format!("http://127.0.0.1:{}", addr.port()),
            Some("test-token".into()),
        )
        .unwrap();
        let resp = client
            .submit_work_from_args(&json!({
                "prompt": "Validar caminho observacional sem fabricar envelope sintético",
                "capability": "text_generation",
                "tau_epistemic_label": "REPORTADO"
            }))
            .await
            .expect("submit_work_from_args observacional deve suceder sem envelope sintético");
        assert_eq!(resp["ok"], json!(true));

        let raw_body = server_task.await.unwrap();
        let posted: Value = serde_json::from_slice(&raw_body).unwrap();
        assert!(
            posted.get("agi_protocol_envelope").is_none(),
            "caminho ReadOnlyObservational não pode fabricar agi_protocol_envelope: {posted}"
        );
        assert!(
            !posted.to_string().contains("VERIFIED_IN_SCOPE")
                && !posted.to_string().contains("VerifiedInScope"),
            "caminho ReadOnlyObservational não pode forjar VerifiedInScope: {posted}"
        );
        assert_eq!(
            posted["effect_protection_class"],
            json!("READ_ONLY_OBSERVATIONAL")
        );
        assert_eq!(posted["non_effect"], json!(true));
    }

    #[tokio::test]
    async fn submit_work_rejects_missing_agi_protocol_envelope_fail_closed() {
        let client =
            RuntimeHttpClient::try_new("http://127.0.0.1:9", Some("test-token".into())).unwrap();
        let raw_args = json!({
            "prompt": "Submissão de efeito externo protegido sem agi_protocol_envelope deve falhar fechado",
            "capability": "publish",
            "tau_epistemic_label": "REPORTADO"
        });
        let parsed: SubmitWorkArgs = serde_json::from_value(raw_args.clone()).unwrap();

        let err = client
            .submit_work_from_parsed(&parsed, &raw_args)
            .await
            .expect_err("ausência de agi_protocol_envelope deve falhar fechado sem síntese");
        assert!(
            matches!(
                err,
                SubmitWorkDispatchError::MissingAgiProtocolEnvelope { .. }
            ),
            "esperado SubmitWorkDispatchError::MissingAgiProtocolEnvelope, obtido: {err:?}"
        );

        let err_msg = client
            .submit_work_from_args(&raw_args)
            .await
            .expect_err("submit_work_from_args sem envelope deve falhar fechado");
        assert!(
            err_msg.contains("MISSING_AGI_PROTOCOL_ENVELOPE"),
            "esperado código MISSING_AGI_PROTOCOL_ENVELOPE, obtido: {err_msg}"
        );
    }

    #[tokio::test]
    async fn submit_work_rejects_unverified_agi_protocol_envelope_fail_closed_before_dispatch() {
        let fixture = crate::guarded_effect_adapter::tests::TestGuardedBrokerFixture::new();
        let client =
            RuntimeHttpClient::try_new("http://127.0.0.1:9", Some("test-token".into())).unwrap();
        let mut bad_env = fixture
            .make_bundle("unverified-p8")
            .envelope
            .expect("fixture deve produzir envelope");
        bad_env.identity_binding.binding_lifecycle_state = IdentityLifecycleState::Authenticated;

        let err = client
            .submit_work_from_args(&json!({
                "prompt": "Tentativa com P8 não verificado",
                "tau_epistemic_label": "REPORTADO",
                "agi_protocol_envelope": bad_env
            }))
            .await
            .expect_err("envelope fora de VERIFIED_IN_SCOPE deve falhar fechado antes do HTTP");
        assert!(
            err.contains("UNVERIFIED_IDENTITY_SCOPE"),
            "esperado código UNVERIFIED_IDENTITY_SCOPE, obtido: {err}"
        );
    }
}
