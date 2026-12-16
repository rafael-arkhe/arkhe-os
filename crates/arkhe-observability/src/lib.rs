#![forbid(unsafe_code)]
//! Shared Prometheus metrics exposition and low-cardinality HTTP/TCP instrumentation
//! for Arkhe runtime services.
//!
//! Guardrails:
//! - Metric labels never include query strings, tenant identifiers, JWTs, wallet
//!   addresses, or raw unmatched URL paths.
//! - Route labels always use Axum's `MatchedPath` template with `"unmatched"` fallback.
//! - HTTP methods are normalized to RFC verbs with `"_OTHER"` fallback.

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use std::thread::JoinHandle;
use std::time::Duration;
use subtle::ConstantTimeEq;

/// Standard latency histogram buckets (in seconds) shared across all Arkhe services.
pub const STANDARD_HTTP_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// Canonical Prometheus text exposition content type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Initializes and returns the process-wide Prometheus recorder handle.
///
/// Safe to call multiple times from different routers or services in the same process.
pub fn prometheus_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        let handle = PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full("http_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid http_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("axum_http_requests_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid axum_http_requests_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("arkhe_evidence_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid arkhe_evidence_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("omninode_request_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid omninode_request_duration_seconds buckets")
            .set_buckets_for_metric(
                Matcher::Full("hyperspace_message_duration_seconds".into()),
                STANDARD_HTTP_BUCKETS,
            )
            .expect("valid hyperspace_message_duration_seconds buckets")
            .install_recorder()
            .expect("metrics recorder installation failed");

        metrics::describe_counter!(
            "http_requests_total",
            "Total HTTP requests served, labeled by service, method, matched path, and status code."
        );
        metrics::describe_histogram!(
            "http_request_duration_seconds",
            "HTTP request latency in seconds, labeled by service, method, matched path, and status code."
        );
        handle
    })
}

/// Renders the current Prometheus text exposition payload from the shared recorder.
pub fn render_metrics() -> String {
    let handle = prometheus_handle();
    handle.run_upkeep();
    handle.render()
}

/// Normalizes an HTTP method string into a bounded low-cardinality label.
pub fn normalize_http_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "_OTHER",
    }
}

/// Constant-time verification of an `Authorization: Bearer <token>` header value.
pub fn verify_bearer_header(auth_header: Option<&str>, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(header_val) = auth_header else {
        return false;
    };
    let Some(provided) = header_val.strip_prefix("Bearer ") else {
        return false;
    };
    provided.len() == expected_token.len()
        && bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

/// Records an HTTP request counter and duration histogram sample directly.
pub fn record_http_request(
    service: &'static str,
    method: &str,
    matched_path: Option<&str>,
    status_code: u16,
    duration: Duration,
) {
    let _ = prometheus_handle();
    let method_label = normalize_http_method(method);
    let path_label = matched_path.unwrap_or("unmatched").to_string();
    let status_label = status_code.to_string();

    metrics::counter!(
        "http_requests_total",
        "service" => service,
        "method" => method_label,
        "path" => path_label.clone(),
        "status" => status_label.clone(),
    )
    .increment(1);

    metrics::histogram!(
        "http_request_duration_seconds",
        "service" => service,
        "method" => method_label,
        "path" => path_label,
        "status" => status_label,
    )
    .record(duration.as_secs_f64());
}

/// Handle to a background synchronous loopback HTTP `/metrics` listener.
pub struct SyncMetricsServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl SyncMetricsServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SyncMetricsServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns a lightweight synchronous HTTP `/metrics` listener for TCP/non-Axum services.
///
/// Serves `GET /metrics` with Prometheus text exposition and returns `404` for other paths.
pub fn spawn_sync_metrics_server(
    bind_addr: &str,
    service: &'static str,
) -> std::io::Result<SyncMetricsServerHandle> {
    let _ = prometheus_handle();
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let join = std::thread::Builder::new()
        .name(format!("{service}-metrics"))
        .spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let start = std::time::Instant::now();
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let req_line = String::from_utf8_lossy(&buf[..n]);
                        let mut parts = req_line.lines().next().unwrap_or("").split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let raw_path = parts.next().unwrap_or("");
                        let path_only = raw_path.split('?').next().unwrap_or("");

                        if method == "GET" && path_only == "/metrics" {
                            record_http_request(
                                service,
                                "GET",
                                Some("/metrics"),
                                200,
                                start.elapsed(),
                            );
                            let body = render_metrics();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else if method == "GET" && path_only == "/health" {
                            record_http_request(
                                service,
                                "GET",
                                Some("/health"),
                                200,
                                start.elapsed(),
                            );
                            let body = "ok\n";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else {
                            record_http_request(service, method, None, 404, start.elapsed());
                            let body = "not found\n";
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                }
            }
        })?;

    Ok(SyncMetricsServerHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

#[cfg(feature = "axum")]
pub mod axum_metrics {
    use super::*;
    use axum::{
        extract::{MatchedPath, Request},
        http::{header, HeaderMap, StatusCode},
        middleware::{self, Next},
        response::{IntoResponse, Response},
        routing::get,
        Router,
    };
    use std::time::Instant;

    /// Axum middleware that records `http_requests_total` and `http_request_duration_seconds`
    /// using low-cardinality matched route templates (`unmatched` fallback).
    pub async fn track_http_metrics(
        service: &'static str,
        request: Request,
        next: Next,
    ) -> Response {
        let method = normalize_http_method(request.method().as_str());
        let matched_path = request
            .extensions()
            .get::<MatchedPath>()
            .map(|p| p.as_str().to_string());
        let start = Instant::now();
        let response = next.run(request).await;
        record_http_request(
            service,
            method,
            matched_path.as_deref(),
            response.status().as_u16(),
            start.elapsed(),
        );
        response
    }

    /// Serves the shared Prometheus text exposition format.
    pub async fn metrics_handler() -> Response {
        (
            [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
            render_metrics(),
        )
            .into_response()
    }

    /// Serves the shared Prometheus text exposition format, enforcing Bearer token auth
    /// when `expected_token` is `Some(...)`.
    pub async fn metrics_handler_with_bearer(
        headers: HeaderMap,
        expected_token: Option<Arc<String>>,
    ) -> Response {
        if let Some(expected) = expected_token.as_deref() {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !verify_bearer_header(auth, expected) {
                let locale = resolve_locale(&headers);
                let message = arkhe_l10n::t_for(locale, "http.unauthorized");
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({
                        "code": "unauthorized",
                        "error": message,
                        "message": message,
                    })),
                )
                    .into_response();
                apply_language_headers(resp.headers_mut(), locale);
                return resp;
            }
        }
        metrics_handler().await
    }

    /// Resolve o idioma negociado a partir do cabeçalho `Accept-Language` (padrão `pt-BR`).
    pub fn resolve_locale(headers: &HeaderMap) -> arkhe_l10n::Locale {
        let raw = headers.get("accept-language").and_then(|v| v.to_str().ok());
        arkhe_l10n::Locale::from_accept_language(raw)
    }

    /// Aplica os cabeçalhos padrão de idioma (`Content-Language` e `Vary: Accept-Language`).
    pub fn apply_language_headers(headers: &mut HeaderMap, locale: arkhe_l10n::Locale) {
        if !headers.contains_key(header::CONTENT_LANGUAGE) {
            headers.insert(
                header::CONTENT_LANGUAGE,
                header::HeaderValue::from_static(locale.as_str()),
            );
        }
        match headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
            Some(existing)
                if existing
                    .split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("accept-language")) => {}
            Some(existing) if !existing.trim().is_empty() => {
                if let Ok(merged) =
                    header::HeaderValue::from_str(&format!("{existing}, Accept-Language"))
                {
                    headers.insert(header::VARY, merged);
                }
            }
            _ => {
                headers.insert(
                    header::VARY,
                    header::HeaderValue::from_static("Accept-Language"),
                );
            }
        }
    }

    /// Camada Axum/Tower que injeta `Locale` na requisição e garante `Content-Language` e
    /// `Vary: Accept-Language` em todas as respostas de erro (`4xx`/`5xx`), preservando
    /// integralmente respostas `2xx` (como `/metrics`).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct LanguageEnforcementLayer;

    impl LanguageEnforcementLayer {
        pub const fn new() -> Self {
            Self
        }
    }

    impl<S> tower_layer::Layer<S> for LanguageEnforcementLayer {
        type Service = LanguageEnforcementService<S>;

        fn layer(&self, inner: S) -> Self::Service {
            LanguageEnforcementService { inner }
        }
    }

    #[derive(Debug, Clone)]
    pub struct LanguageEnforcementService<S> {
        inner: S,
    }

    impl<S> tower_service::Service<Request> for LanguageEnforcementService<S>
    where
        S: tower_service::Service<Request, Response = Response> + Send + 'static,
        S::Future: Send + 'static,
    {
        type Response = Response;
        type Error = S::Error;
        type Future = std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
        >;

        fn poll_ready(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, mut req: Request) -> Self::Future {
            let locale = resolve_locale(req.headers());
            req.extensions_mut().insert(locale);
            let fut = self.inner.call(req);
            Box::pin(async move {
                let mut resp = fut.await?;
                let status = resp.status();
                if status.is_client_error() || status.is_server_error() {
                    let is_json = resp
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
                        .unwrap_or(false);
                    if !is_json && !resp.headers().contains_key(header::CONTENT_LANGUAGE) {
                        let (code, key) = match status {
                            StatusCode::BAD_REQUEST => ("bad_request", "http.bad_request"),
                            StatusCode::UNAUTHORIZED => ("unauthorized", "http.unauthorized"),
                            StatusCode::FORBIDDEN => ("forbidden", "http.forbidden"),
                            StatusCode::NOT_FOUND => ("not_found", "http.not_found"),
                            StatusCode::METHOD_NOT_ALLOWED => {
                                ("method_not_allowed", "http.method_not_allowed")
                            }
                            StatusCode::PAYLOAD_TOO_LARGE => {
                                ("payload_too_large", "http.payload_too_large")
                            }
                            StatusCode::UNPROCESSABLE_ENTITY => {
                                ("unprocessable_entity", "http.unprocessable_entity")
                            }
                            StatusCode::SERVICE_UNAVAILABLE => {
                                ("service_unavailable", "http.service_unavailable")
                            }
                            _ => ("internal_error", "http.internal_error"),
                        };
                        let msg = arkhe_l10n::t_for(locale, key);
                        let mut localized = (
                            status,
                            axum::Json(serde_json::json!({
                                "code": code,
                                "error": msg,
                                "message": msg,
                            })),
                        )
                            .into_response();
                        apply_language_headers(localized.headers_mut(), locale);
                        return Ok(localized);
                    }
                    apply_language_headers(resp.headers_mut(), locale);
                }
                Ok(resp)
            })
        }
    }

    /// Attaches HTTP request counter and latency histogram middleware to a router
    /// without registering a `/metrics` route (useful for sub-routers merged into a parent).
    pub fn apply_http_metrics_layer<S>(router: Router<S>, service: &'static str) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let _ = prometheus_handle();
        router
            .layer(LanguageEnforcementLayer::new())
            .layer(middleware::from_fn(
                move |req: Request, next: Next| async move {
                    track_http_metrics(service, req, next).await
                },
            ))
    }

    /// Registers `GET /metrics` and attaches low-cardinality HTTP metrics middleware.
    pub fn instrument_router(router: Router, service: &'static str) -> Router {
        instrument_router_at(router, "/metrics", service, None)
    }

    /// Registers `GET /metrics` with optional Bearer token authentication and attaches
    /// low-cardinality HTTP metrics middleware.
    pub fn instrument_router_with_bearer(
        router: Router,
        service: &'static str,
        bearer_token: Option<String>,
    ) -> Router {
        instrument_router_at(router, "/metrics", service, bearer_token)
    }

    /// Registers a metrics endpoint at a custom path (e.g. `/v1/governed/metrics`)
    /// with optional Bearer token authentication and attaches HTTP metrics middleware.
    pub fn instrument_router_at(
        router: Router,
        metrics_path: &str,
        service: &'static str,
        bearer_token: Option<String>,
    ) -> Router {
        let _ = prometheus_handle();
        let token = bearer_token.map(Arc::new);
        let instrumented = router.route(
            metrics_path,
            get(move |headers: HeaderMap| {
                let token = token.clone();
                async move { metrics_handler_with_bearer(headers, token).await }
            }),
        );
        apply_http_metrics_layer(instrumented, service)
    }
}

#[cfg(feature = "axum")]
pub use axum_metrics::{
    apply_http_metrics_layer, apply_language_headers, instrument_router, instrument_router_at,
    instrument_router_with_bearer, metrics_handler, metrics_handler_with_bearer, resolve_locale,
    track_http_metrics, LanguageEnforcementLayer, LanguageEnforcementService,
};

#[cfg(feature = "tokio-server")]
pub mod tokio_server {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    /// Spawns a Tokio background task serving `GET /metrics` on `bind_addr`.
    pub async fn spawn_metrics_http_server(
        bind_addr: SocketAddr,
        service: &'static str,
    ) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let _ = prometheus_handle();
        let listener = TokioTcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let start = std::time::Instant::now();
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req_line = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = req_line.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let raw_path = parts.next().unwrap_or("");
                    let path_only = raw_path.split('?').next().unwrap_or("");

                    if method == "GET" && path_only == "/metrics" {
                        record_http_request(service, "GET", Some("/metrics"), 200, start.elapsed());
                        let body = render_metrics();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "GET" && path_only == "/health" {
                        record_http_request(service, "GET", Some("/health"), 200, start.elapsed());
                        let body = "ok\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        record_http_request(service, method, None, 404, start.elapsed());
                        let body = "not found\n";
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        Ok((local_addr, task))
    }
}

#[cfg(feature = "tokio-server")]
pub use tokio_server::spawn_metrics_http_server;

#[cfg(all(test, feature = "axum"))]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get, Router};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn emits_standard_counters_histograms_and_blocks_pii_labels() {
        let app = instrument_router(
            Router::new().route("/v1/items/{id}", get(|| async { "ok" })),
            "test-obs-svc",
        );

        let resp = app
            .clone()
            .oneshot(
                Request::get("/v1/items/secret-wallet-123?jwt=secret-jwt&tenant=acme")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let unmatched = app
            .clone()
            .oneshot(
                Request::get("/unknown/sensitive-raw-path")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unmatched.status(), axum::http::StatusCode::NOT_FOUND);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), axum::http::StatusCode::OK);
        let body = String::from_utf8(
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();

        assert!(body.contains("http_requests_total"));
        assert!(body.contains("http_request_duration_seconds_bucket"));
        assert!(body.contains("service=\"test-obs-svc\""));
        assert!(body.contains("path=\"/v1/items/{id}\""));
        assert!(body.contains("path=\"unmatched\""));
        for forbidden in [
            "secret-wallet-123",
            "secret-jwt",
            "acme",
            "sensitive-raw-path",
        ] {
            assert!(!body.contains(forbidden), "metrics leaked {forbidden}");
        }
    }

    #[tokio::test]
    async fn bearer_protected_metrics_enforces_token() {
        let app = instrument_router_with_bearer(
            Router::new().route("/health", get(|| async { "ok" })),
            "test-bearer-svc",
            Some("super-secret-metrics-token".to_string()),
        );

        let unauth = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), axum::http::StatusCode::UNAUTHORIZED);

        let auth = app
            .oneshot(
                Request::get("/metrics")
                    .header("authorization", "Bearer super-secret-metrics-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn sync_metrics_server_serves_prometheus_text() {
        let handle = spawn_sync_metrics_server("127.0.0.1:0", "test-sync-svc").unwrap();
        let addr = handle.local_addr();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("http_requests_total"));
        assert!(resp.contains("http_request_duration_seconds_bucket"));
        handle.shutdown();
    }
}
