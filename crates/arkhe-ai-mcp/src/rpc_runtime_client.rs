use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_runtime_client::{
    ArkheRuntimeClient, ProposedWork, RuntimeClientError, RuntimeCredentialProvider, WorkIntentType,
};
use serde_json::{json, Value};

use crate::rpc::{validate_submit_work_p9_tau_with_manifest, SubmitWorkArgs};
use crate::server::{McpServer, ValidatedAdapterManifest};

/// Timeout padrão aplicado às chamadas HTTP para o `arkhe-runtime`.
pub const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Adaptador assíncrono de `arkhe-ai-mcp` sobre o SDK canônico [`ArkheRuntimeClient`].
#[derive(Debug, Clone)]
pub struct RuntimeHttpClient {
    base_url: String,
    sdk: ArkheRuntimeClient,
    adapter_manifest: Option<Arc<ValidatedAdapterManifest>>,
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
            adapter_manifest: None,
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
            adapter_manifest: None,
        })
    }

    /// Vincula o [`ValidatedAdapterManifest`] validado no boot ao cliente HTTP do runtime.
    pub fn with_validated_manifest(mut self, manifest: ValidatedAdapterManifest) -> Self {
        self.adapter_manifest = Some(Arc::new(manifest));
        self
    }

    /// Vincula uma referência compartilhada ao [`ValidatedAdapterManifest`] do boot.
    pub fn with_validated_manifest_arc(mut self, manifest: Arc<ValidatedAdapterManifest>) -> Self {
        self.adapter_manifest = Some(manifest);
        self
    }

    /// Retorna o [`ValidatedAdapterManifest`] associado a este cliente, quando configurado.
    pub fn adapter_manifest(&self) -> Option<&ValidatedAdapterManifest> {
        self.adapter_manifest.as_deref()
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
        self.submit_work_from_parsed(&parsed, args).await
    }

    pub(crate) async fn submit_work_from_parsed(
        &self,
        parsed: &SubmitWorkArgs,
        raw_args: &Value,
    ) -> Result<Value, String> {
        let label = if let Some(boot_manifest) = self.adapter_manifest.as_deref() {
            validate_submit_work_p9_tau_with_manifest(parsed, raw_args, boot_manifest)
                .map_err(|err| err.to_string())?
        } else {
            let embedded = McpServer::validate_embedded_manifest()
                .map_err(|err| format!("FAIL_CLOSED: manifesto embarcado inválido: {err}"))?;
            validate_submit_work_p9_tau_with_manifest(parsed, raw_args, &embedded)
                .map_err(|err| err.to_string())?
        };
        parsed.validate_tau_discipline()?;
        let actor = self.sdk.default_actor();
        if let Some(proposed) = parsed.proposed_work.as_ref().filter(|v| v.is_object()) {
            let mut forwarded = proposed.clone();
            if let Some(obj) = forwarded.as_object_mut() {
                obj.insert(
                    "tau_epistemic_label".to_string(),
                    Value::String(label.as_str().to_string()),
                );
                if let Some(manifest_id) = parsed.adapter_manifest_id.as_deref() {
                    obj.insert(
                        "adapter_manifest_id".to_string(),
                        Value::String(manifest_id.to_string()),
                    );
                }
            }
            return self
                .sdk
                .submit_work_value_for_actor(actor, &forwarded)
                .await
                .map_err(|e| format!("POST /v1/work falhou: {e}"));
        }
        if parsed.intent.is_some() {
            return self
                .sdk
                .submit_work_value_for_actor(actor, raw_args)
                .await
                .map_err(|e| format!("POST /v1/work falhou: {e}"));
        }

        let prompt = parsed
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "parâmetro obrigatório ausente: `prompt` ou `proposed_work`".to_string()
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

        let mut work = ProposedWork::from_prompt(requested_by, prompt, capability, None, now_secs);
        if capability.trim().eq_ignore_ascii_case("text_generation") {
            work.intent.intent_type = WorkIntentType::DraftDocument;
        }
        // Disciplina epistêmica τ / P10: nunca fabricar telemetria sintética (sobrescreve o
        // default de ProposedWork::from_prompt com None quando o chamador omitir telemetry).
        work.telemetry = parsed.telemetry.clone();
        if let Some(record) = work.worker_record.as_mut() {
            record.confidence_bps = None;
            record.uncertainty_note = Some(if work.telemetry.is_some() {
                "tau=HIPÓTESE: telemetria declarada pelo chamador via arkhe-ai-mcp sem atestação criptográfica do host".to_string()
            } else {
                "tau=INCONCLUSIVO: telemetria de host ausente; proposta submetida via arkhe-ai-mcp sem síntese de métricas".to_string()
            });
        }

        let mut work_value = serde_json::to_value(&work)
            .map_err(|e| format!("falha ao serializar ProposedWork para POST /v1/work: {e}"))?;
        if let Some(obj) = work_value.as_object_mut() {
            obj.insert(
                "tau_epistemic_label".to_string(),
                Value::String(label.as_str().to_string()),
            );
            if let Some(manifest_id) = parsed.adapter_manifest_id.as_deref() {
                obj.insert(
                    "adapter_manifest_id".to_string(),
                    Value::String(manifest_id.to_string()),
                );
            }
        }
        self.sdk
            .submit_work_value_for_actor(actor, &work_value)
            .await
            .map_err(|e| format!("POST /v1/work falhou: {e}"))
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
