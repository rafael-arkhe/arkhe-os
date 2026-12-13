//! Métricas HTTP públicas de baixa cardinalidade, logs estruturados JSON e spans OTLP.
//! Query strings, corpos de requisição, JWTs e identificadores de tenant nunca são atributos de telemetria.

use axum::{
    extract::{MatchedPath, Request},
    http::HeaderMap,
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use axum_prometheus::{EndpointLabel, PrometheusMetricLayerBuilder};
use metrics_exporter_prometheus::PrometheusHandle;
use opentelemetry::{global, propagation::Extractor, trace::TracerProvider};
use opentelemetry_sdk::{propagation::TraceContextPropagator, trace::SdkTracerProvider, Resource};
use std::collections::HashMap;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// Campos canônicos exigidos nos logs estruturados JSON da plataforma Arkhe.
pub const JSON_LOG_FIELDS: &[&str] = &["timestamp", "level", "fields", "target"];

/// Atributos HTTP canônicos de baixa cardinalidade registrados no span `http.server`.
pub const HTTP_SPAN_ATTRIBUTES: &[&str] = &[
    "otel.name",
    "otel.kind",
    "http.request.method",
    "http.route",
    "http.response.status_code",
    "otel.status_code",
];

fn metrics_handle() -> &'static PrometheusHandle {
    arkhe_observability::prometheus_handle()
}

/// Instrumenta um `Router` Axum com endpoint `GET /metrics`, métricas HTTP Prometheus
/// (`http_requests_*` e `axum_http_requests_*`) e middleware `http_span` com propagação W3C `traceparent`.
pub fn instrument_service(app: Router, service: &'static str) -> Router {
    let handle = metrics_handle().clone();
    let layer = PrometheusMetricLayerBuilder::new()
        .with_endpoint_label_type(EndpointLabel::MatchedPathWithFallbackFn(|_| {
            "unmatched".into()
        }))
        .build();
    let with_metrics = app.route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move {
                handle.run_upkeep();
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        arkhe_observability::PROMETHEUS_CONTENT_TYPE,
                    )],
                    handle.render(),
                )
            }
        }),
    );
    arkhe_observability::apply_http_metrics_layer(with_metrics, service)
        .layer(layer)
        .layer(middleware::from_fn(http_span))
}

/// Instrumenta um `Router` Axum do `arkhe-os-core` com endpoint `GET /metrics`, métricas HTTP Prometheus
/// e middleware `http_span` com propagação W3C `traceparent`.
pub fn instrument(app: Router) -> Router {
    instrument_service(app, "arkhe-os-core")
}

struct Headers<'a>(&'a axum::http::HeaderMap);

impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

async fn http_span(request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched");
    let method = match request.method().as_str() {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH" => {
            request.method().as_str()
        }
        _ => "_OTHER",
    };
    let span_method = if method == "_OTHER" { "HTTP" } else { method };
    let name = if route == "unmatched" {
        span_method.to_string()
    } else {
        format!("{span_method} {route}")
    };
    let span = tracing::info_span!(
        "http.server",
        otel.name = %name,
        otel.kind = "server",
        http.request.method = method,
        http.route = route,
        http.response.status_code = tracing::field::Empty,
        otel.status_code = tracing::field::Empty
    );
    let parent = global::get_text_map_propagator(|p| p.extract(&Headers(request.headers())));
    let _ = span.set_parent(parent);
    let response = next.run(request).instrument(span.clone()).await;
    span.record(
        "http.response.status_code",
        response.status().as_u16() as i64,
    );
    if response.status().is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    response
}

/// Inicializa o subscriber de logs JSON (`tracing_subscriber`) e o exportador OTLP opcional.
pub async fn init(
    default_service: &str,
    default_filter: &str,
) -> Result<Option<SdkTracerProvider>, String> {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let fmt = tracing_subscriber::fmt::layer()
        .json()
        .with_current_span(false)
        .with_span_list(false);
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if let Some(endpoint) = endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let exporter = tokio::task::spawn_blocking(move || {
            opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint(endpoint)
                .with_timeout(std::time::Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;

        let service = std::env::var("OTEL_SERVICE_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_service.to_string());
        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(
                Resource::builder()
                    .with_service_name(service.clone())
                    .build(),
            )
            .build();
        let tracer = provider.tracer(service);
        global::set_tracer_provider(provider.clone());
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .with(tracing_opentelemetry::layer().with_tracer(tracer))
            .try_init()
            .map_err(|e| e.to_string())?;
        Ok(Some(provider))
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .try_init()
            .map_err(|e| e.to_string())?;
        Ok(None)
    }
}

/// Encerra o provedor OTLP em thread bloqueante dedicada.
pub async fn shutdown(provider: Option<SdkTracerProvider>) {
    if let Some(provider) = provider {
        let _ = tokio::task::spawn_blocking(move || provider.shutdown()).await;
    }
}

/// Aguarda sinais de encerramento gracioso (`SIGINT` ou `SIGTERM`).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Captura apenas metadados W3C permitidos (`traceparent` e `tracestate`, <= 512 bytes).
pub fn capture_context() -> HashMap<String, String> {
    let mut context = HashMap::new();
    global::get_text_map_propagator(|p| {
        p.inject_context(&tracing::Span::current().context(), &mut context)
    });
    context.retain(|k, v| matches!(k.as_str(), "traceparent" | "tracestate") && v.len() <= 512);
    context
}

/// Restaura o contexto pai W3C em um span `tracing`.
pub fn restore_parent(span: &tracing::Span, context: &HashMap<String, String>) {
    let parent = global::get_text_map_propagator(|p| p.extract(context));
    let _ = span.set_parent(parent);
}

/// Inicializa o subscriber `tracing` em formato JSON delimitado por nova linha em stdout.
///
/// Funciona de forma autônoma sem proxy sidecar ou OpenTelemetry Collector.
pub fn init_json_logging(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(filter)
        .try_init();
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

    let span = tracing::info_span!(
        "http_request",
        http.method = %method,
        http.route = %route,
        trace_id = trace_id,
        parent_span_id = parent_span_id,
    );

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
    use tracing_subscriber::fmt::MakeWriter;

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
}
