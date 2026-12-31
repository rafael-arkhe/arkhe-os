use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_runtime_client::{
    ArkheRuntimeClient, ProposedWork, RuntimeClientError, RuntimeCredentialProvider, WorkIntentType,
};
use arkhe_usf::contracts::USF_FREEZE_GATE_CODE;
use arkhe_usf::execution_broker::ExecutionBroker;
use serde_json::{json, Value};

use crate::guarded_effect_adapter::{
    ExecutionBrokerEffectAdapter, GuardedExternalEffectAdapter, GuardedExternalEffectBundle,
    GuardedExternalEffectError,
};
use crate::rpc::{validate_submit_work_p9_tau, SubmitWorkArgs, TauEpistemicLabel};
use crate::server::{McpServer, ValidatedAdapterManifest};

/// Timeout padrão aplicado às chamadas HTTP para o `arkhe-runtime`.
pub const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Erro estruturado da submissão de trabalho no `RuntimeHttpClient`, separando
/// bloqueios *fail-closed* do [`GuardedExternalEffectAdapter`] de falhas HTTP/RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SubmitWorkDispatchError {
    GuardedDispatchDenied(GuardedExternalEffectError),
    RuntimeRequestFailed(String),
}

impl fmt::Display for SubmitWorkDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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

        let mut forwarded = if let Some(proposed) =
            parsed.proposed_work.as_ref().filter(|v| v.is_object())
        {
            proposed.clone()
        } else if parsed.intent.is_some() {
            raw_args.clone()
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
            let capability = parsed.capability.as_deref().unwrap_or("text_generation");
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

            serde_json::to_value(&work).map_err(|e| {
                SubmitWorkDispatchError::RuntimeRequestFailed(format!(
                    "falha ao serializar ProposedWork para POST /v1/work: {e}"
                ))
            })?
        };

        attach_epistemic_metadata(&mut forwarded, label, active_manifest_id);
        self.dispatch_work_via_guarded_adapter(
            actor,
            &mut forwarded,
            parsed.guarded_effect.as_ref(),
        )
        .await
    }

    async fn dispatch_work_via_guarded_adapter(
        &self,
        actor: &str,
        forwarded: &mut Value,
        guarded_effect: Option<&GuardedExternalEffectBundle>,
    ) -> Result<Value, SubmitWorkDispatchError> {
        if let Some(obj) = forwarded.as_object_mut() {
            obj.remove("guarded_effect");
        }

        match guarded_effect {
            Some(bundle) => {
                let payload_bytes = serde_json::to_vec(forwarded).map_err(|e| {
                    SubmitWorkDispatchError::RuntimeRequestFailed(format!(
                        "falha ao serializar payload para despacho guardado USF: {e}"
                    ))
                })?;
                let guarded = self
                    .guarded_effect_adapter
                    .dispatch_external_effect(
                        &bundle.decision,
                        &bundle.dispatch,
                        &bundle.observed_process,
                        bundle.envelope.as_ref(),
                        &payload_bytes,
                    )
                    .map_err(SubmitWorkDispatchError::GuardedDispatchDenied)?;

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
            None if self.guarded_effect_adapter.requires_guarded_envelope() => {
                return Err(SubmitWorkDispatchError::GuardedDispatchDenied(
                    GuardedExternalEffectError::MissingEnvelope {
                        detail: "efeito externo protegido rejeitado fail-closed: pacote `guarded_effect` com `AgiProtocolDispatchEnvelope` (P9->P8->P7-HLC->P6) ausente".to_string(),
                    },
                ));
            }
            None => {}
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
}
