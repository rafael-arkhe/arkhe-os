//! Inicialização leve de logs JSON estruturados e correlação W3C `traceparent`.
//!
//! Guardrails de privacidade: query strings, corpos de requisição, JWTs e tokens
//! secretos nunca são registrados nos campos de log.

pub use arkhe_telemetry::{
    capture_context, current_traceparent, instrument_layers, restore_parent, shutdown_signal,
    JsonLogLayer, TelemetryGuard,
};

/// Aplica as camadas de telemetria OTLP/W3C (`arkhe-telemetry`) e a exposição
/// Prometheus `GET /metrics` de baixa cardinalidade (`arkhe-observability`).
pub fn instrument<S>(app: axum::Router<S>) -> axum::Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    arkhe_observability::instrument_router(instrument_layers(app), "arkhe-os-core")
}

use axum::{
    extract::{MatchedPath, Request},
    http::HeaderMap,
    middleware::Next,
    response::Response,
};
use std::collections::HashMap;
use tracing::Instrument;

const MAX_TRACESTATE_BYTES: usize = 512;

/// Inicializa o subscriber `tracing` em formato JSON delimitado por nova linha em stdout
/// por meio do crate compartilhado `arkhe-telemetry`.
///
/// Funciona de forma autônoma sem proxy sidecar ou OpenTelemetry Collector.
pub fn init_json_logging(default_filter: &str) {
    let filter = default_filter.to_owned();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = arkhe_telemetry::init("arkhe-os-core", &filter).await;
        });
    }
}

/// Extrai `(trace_id, parent_span_id)` de um cabeçalho W3C `traceparent` válido.
///
/// Formato esperado: `<version:2hex>-<trace_id:32hex>-<parent_id:16hex>-<flags:2hex>`.
/// Rejeita versão `ff`, `trace_id` todo zero ou `parent_span_id` todo zero.
pub fn parse_traceparent(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    parse_traceparent_str(raw)
}

/// Analisa uma string W3C `traceparent` e retorna `(trace_id, parent_span_id)` normalizados em minúsculas.
pub fn parse_traceparent_str(raw: &str) -> Option<(String, String)> {
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let is_hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_hex(version, 2)
        || version.eq_ignore_ascii_case("ff")
        || !is_hex(trace_id, 32)
        || !is_hex(parent_span_id, 16)
        || !is_hex(flags, 2)
    {
        return None;
    }

    if trace_id.bytes().all(|b| b == b'0') || parent_span_id.bytes().all(|b| b == b'0') {
        return None;
    }

    Some((
        trace_id.to_ascii_lowercase(),
        parent_span_id.to_ascii_lowercase(),
    ))
}

/// Extrai um carrier W3C sanitizado (`traceparent` e opcionalmente `tracestate`)
/// a partir dos cabeçalhos HTTP de entrada.
///
/// - Valida `traceparent` via [`parse_traceparent_str`] e só insere o valor normalizado
///   em minúsculas quando válido (fail-closed para versão `ff`, IDs zerados ou malformados).
/// - Copia `tracestate` somente quando `traceparent` é válido, possui texto ASCII/UTF-8
///   imprimível (sem caracteres de controle) e respeita o limite máximo de 512 bytes.
pub fn extract_w3c_carrier(headers: &HeaderMap) -> HashMap<String, String> {
    let Some(raw_traceparent) = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return HashMap::new();
    };

    if parse_traceparent_str(raw_traceparent).is_none() {
        return HashMap::new();
    }

    let mut carrier = HashMap::with_capacity(2);
    carrier.insert(
        "traceparent".to_string(),
        raw_traceparent.to_ascii_lowercase(),
    );

    if let Some(raw_tracestate) = headers
        .get("tracestate")
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .map(str::trim)
        .filter(|ts| {
            !ts.is_empty()
                && ts.len() <= MAX_TRACESTATE_BYTES
                && ts.chars().all(|c| !c.is_control())
        })
    {
        carrier.insert("tracestate".to_string(), raw_tracestate.to_string());
    }

    carrier
}

/// Middleware Axum que extrai `traceparent` W3C e anexa `trace_id` e `parent_span_id`
/// ao span raiz da requisição sem registrar query strings, bodies, JWTs ou segredos.
pub async fn http_trace_middleware(request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_owned();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());

    let parsed = parse_traceparent(request.headers());
    let trace_id = parsed.as_ref().map(|(t, _)| t.as_str());
    let parent_span_id = parsed.as_ref().map(|(_, p)| p.as_str());
    let carrier = extract_w3c_carrier(request.headers());

    let span = tracing::info_span!(
        "http_request",
        http.method = %method,
        http.route = %route,
        trace_id = trace_id,
        parent_span_id = parent_span_id,
    );
    if !carrier.is_empty() {
        restore_parent(&span, &carrier);
    }

    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16();
    span.in_scope(|| {
        tracing::info!(
            http.method = %method,
            http.route = %route,
            http.status_code = status,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            "http request completed"
        );
    });
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{middleware, routing::get, Router};
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::{fmt::MakeWriter, EnvFilter};

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufWriter(Arc::clone(&self.0))
        }
    }

    #[test]
    fn parses_valid_w3c_traceparent_and_rejects_invalid() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (tid, pid) = parse_traceparent_str(valid).expect("valid traceparent");
        assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(pid, "00f067aa0ba902b7");

        // Rejeita trace_id ou parent_span_id zerados, versão ff ou tamanho inválido
        assert!(
            parse_traceparent_str("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
                .is_none()
        );
        assert!(
            parse_traceparent_str("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
                .is_none()
        );
        assert!(
            parse_traceparent_str("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                .is_none()
        );
        assert!(parse_traceparent_str("malformed").is_none());
    }

    /// Teste ponta a ponta: envia uma requisição com cabeçalho W3C `traceparent`
    /// através de um proxy de borda até o serviço HTTP e valida que o span do proxy
    /// e os logs JSON do serviço compartilham o mesmo `trace_id`, sem vazar query string ou JWT.
    #[tokio::test]
    async fn e2e_proxy_and_service_json_logs_share_trace_id_without_leaking_secrets() {
        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_current_span(true)
            .with_span_list(false)
            .with_writer(buf.clone())
            .with_env_filter(EnvFilter::new("info"))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        // 1. Sobe o serviço HTTP instrumentado com http_trace_middleware.
        let service_app = Router::new()
            .route("/health", get(|| async { "OK" }))
            .layer(middleware::from_fn(http_trace_middleware));
        let service_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service_addr = service_listener.local_addr().unwrap();
        let service_handle = tokio::spawn(async move {
            let _ = axum::serve(service_listener, service_app).await;
        });

        // 2. Sobe um proxy de borda que captura o span HTTP (trace_id) e propaga traceparent.
        let proxy_recorded_trace_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&proxy_recorded_trace_ids);
        let client = reqwest::Client::new();
        let proxy_app = Router::new().route(
            "/health",
            get(move |headers: HeaderMap| {
                let recorded = Arc::clone(&recorded_clone);
                let client = client.clone();
                async move {
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                        .unwrap_or_else(|| {
                            "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01".into()
                        });
                    if let Some((tid, _)) = parse_traceparent_str(&tp) {
                        recorded.lock().unwrap().push(tid);
                    }
                    let resp = client
                        .get(format!(
                            "http://{service_addr}/health?secret=super_secret_qs"
                        ))
                        .header("traceparent", tp)
                        .header("authorization", "Bearer eyJ.secret.jwt")
                        .send()
                        .await
                        .unwrap();
                    resp.text().await.unwrap()
                }
            }),
        );
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_handle = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });

        // 3. Executa a requisição pelo proxy com W3C traceparent conhecido.
        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let expected_parent_id = "00f067aa0ba902b7";
        let traceparent = format!("00-{expected_trace_id}-{expected_parent_id}-01");

        let http = reqwest::Client::new();
        let body = http
            .get(format!("http://{proxy_addr}/health"))
            .header("traceparent", &traceparent)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "OK");

        // Também testa modo autônomo (sem proxy, sem traceparent).
        let standalone_body = http
            .get(format!("http://{service_addr}/health"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(standalone_body, "OK");

        proxy_handle.abort();
        service_handle.abort();

        // 4. Verifica que o span do proxy e o log JSON do serviço compartilham o mesmo trace_id.
        let proxy_trace_ids = proxy_recorded_trace_ids.lock().unwrap().clone();
        assert_eq!(proxy_trace_ids, vec![expected_trace_id.to_string()]);

        let raw_logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = raw_logs
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("each log line must be valid NDJSON"))
            .collect();
        assert!(
            lines.len() >= 2,
            "expected at least 2 JSON log lines, got: {raw_logs}"
        );

        let traced_log = lines
            .iter()
            .find(|v| v.get("trace_id").and_then(|t| t.as_str()) == Some(expected_trace_id))
            .expect("service JSON log must contain matching trace_id");
        assert_eq!(
            traced_log.get("parent_span_id").and_then(|p| p.as_str()),
            Some(expected_parent_id)
        );
        assert_eq!(
            traced_log
                .get("span")
                .and_then(|s| s.get("trace_id"))
                .and_then(|t| t.as_str()),
            Some(expected_trace_id)
        );

        // Guardrail: nenhum segredo, JWT ou query string pode aparecer nos logs.
        assert!(!raw_logs.contains("super_secret_qs"));
        assert!(!raw_logs.contains("eyJ.secret.jwt"));
    }

    #[test]
    fn extract_w3c_carrier_validates_and_sanitizes_headers() {
        use axum::http::HeaderValue;

        // Válido: normaliza traceparent para minúsculas e preserva tracestate válido.
        let mut valid_headers = HeaderMap::new();
        valid_headers.insert(
            "traceparent",
            HeaderValue::from_static(" 00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01 "),
        );
        valid_headers.insert(
            "tracestate",
            HeaderValue::from_static("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"),
        );
        let carrier = extract_w3c_carrier(&valid_headers);
        assert_eq!(
            carrier.get("traceparent").map(String::as_str),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        );
        assert_eq!(
            carrier.get("tracestate").map(String::as_str),
            Some("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE")
        );

        // Adversarial: traceparent zerado/ff/malformado rejeita tudo (inclusive tracestate).
        for bad in [
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "malformed",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", HeaderValue::from_static(bad));
            headers.insert("tracestate", HeaderValue::from_static("vendor=1"));
            assert!(
                extract_w3c_carrier(&headers).is_empty(),
                "invalid traceparent `{bad}` must yield empty carrier"
            );
        }

        // Sem traceparent, tracestate sozinho é descartado.
        let mut only_state = HeaderMap::new();
        only_state.insert("tracestate", HeaderValue::from_static("vendor=1"));
        assert!(extract_w3c_carrier(&only_state).is_empty());

        // tracestate > 512 bytes é descartado mantendo traceparent válido.
        let mut oversized = HeaderMap::new();
        oversized.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let huge_state = format!("k={}", "a".repeat(MAX_TRACESTATE_BYTES));
        oversized.insert("tracestate", HeaderValue::from_str(&huge_state).unwrap());
        let carrier = extract_w3c_carrier(&oversized);
        assert!(carrier.contains_key("traceparent"));
        assert!(!carrier.contains_key("tracestate"));

        // tracestate com caractere de controle (\t) é descartado.
        let mut control_state = HeaderMap::new();
        control_state.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        control_state.insert("tracestate", HeaderValue::from_bytes(b"k=v\tbad").unwrap());
        let carrier = extract_w3c_carrier(&control_state);
        assert!(carrier.contains_key("traceparent"));
        assert!(!carrier.contains_key("tracestate"));
    }

    #[tokio::test]
    async fn http_trace_middleware_restores_otel_parent_context_for_downstream_propagation() {
        use axum::{body::Body, http::Request as HttpRequest, Json};
        use http_body_util::BodyExt;
        use opentelemetry::global;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use tower::ServiceExt;

        let _telemetry_guard = arkhe_telemetry::init("arkhe-os-core-test", "info")
            .await
            .ok();
        global::set_text_map_propagator(TraceContextPropagator::new());

        let app = Router::new()
            .route(
                "/downstream",
                get(|| async {
                    let ctx = capture_context();
                    let tp = current_traceparent();
                    Json(serde_json::json!({
                        "traceparent": tp,
                        "tracestate": ctx.get("tracestate").cloned(),
                    }))
                }),
            )
            .layer(middleware::from_fn(http_trace_middleware));

        // 1. Caso positivo: traceparent + tracestate válidos são restaurados no span
        //    e propagados para chamadas downstream via capture_context() / current_traceparent().
        let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let incoming_parent_id = "00f067aa0ba902b7";
        let incoming_tp = format!("00-{incoming_trace_id}-{incoming_parent_id}-01");
        let incoming_ts = "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE";

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::get("/downstream")
                    .header("traceparent", &incoming_tp)
                    .header("tracestate", incoming_ts)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let propagated_tp = payload["traceparent"]
            .as_str()
            .expect("current_traceparent() must be populated inside handler");
        let (child_trace_id, child_span_id) =
            parse_traceparent_str(propagated_tp).expect("propagated traceparent must be valid W3C");
        assert_eq!(
            child_trace_id, incoming_trace_id,
            "downstream trace_id must inherit incoming W3C trace_id"
        );
        assert_ne!(
            child_span_id, incoming_parent_id,
            "downstream span_id must be a fresh child span id"
        );
        assert_eq!(
            payload["tracestate"].as_str(),
            Some(incoming_ts),
            "downstream tracestate must preserve incoming W3C tracestate"
        );

        // 2. Caso negativo/adversarial: traceparent zerado ou malformado não é propagado
        //    e não sobrescreve um contexto OpenTelemetry já ativo.
        let outer_span = tracing::info_span!("outer_active_context");
        let outer_trace_id = outer_span.in_scope(|| {
            let outer_tp = current_traceparent().expect("outer span must have active traceparent");
            parse_traceparent_str(&outer_tp)
                .expect("valid outer traceparent")
                .0
        });

        for bad_tp in [
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "not-a-valid-traceparent",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::get("/downstream")
                        .header("traceparent", bad_tp)
                        .header("tracestate", "attacker=1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .instrument(outer_span.clone())
                .await
                .unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();

            let propagated_tp = payload["traceparent"]
                .as_str()
                .expect("outer active traceparent should remain valid");
            let (active_trace_id, _) =
                parse_traceparent_str(propagated_tp).expect("valid traceparent");
            assert_eq!(
                active_trace_id, outer_trace_id,
                "malformed/zeroed traceparent `{bad_tp}` must not overwrite active trace_id"
            );
            assert_ne!(active_trace_id, "00000000000000000000000000000000");
            assert_ne!(
                payload["tracestate"].as_str(),
                Some("attacker=1"),
                "tracestate from invalid traceparent `{bad_tp}` must not be propagated"
            );
        }
    }
}
