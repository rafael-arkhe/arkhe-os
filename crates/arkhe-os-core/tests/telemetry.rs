use arkhe_os_core::telemetry::{instrument, JsonLogLayer, JSON_LOG_FIELDS};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    routing::get,
    Router,
};
use http_body_util::BodyExt;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn arkhe_os_telemetry_traceparent_json_logs_and_metrics() {
    let buffer = BufferWriter::default();
    let subscriber =
        tracing_subscriber::registry().with(JsonLogLayer::with_writer("arkhe-os", buffer.clone()));

    let app = instrument(Router::new().route(
        "/status",
        get(|| async {
            tracing::info!(event = "status_checked", "ok");
            "OK"
        }),
    ));

    async {
        let resp = app
            .clone()
            .oneshot(
                Request::get("/status?secret=query-leak")
                    .header("authorization", "Bearer jwt-leak")
                    .header("x-tenant-id", "tenant-leak")
                    .header(
                        "traceparent",
                        "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let text = String::from_utf8(
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("axum_http_requests_total"));
        for secret in ["query-leak", "jwt-leak", "tenant-leak"] {
            assert!(!text.contains(secret), "metric leaked {secret}");
        }
    }
    .with_subscriber(subscriber)
    .await;

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<serde_json::Value> = logs
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSON log"))
        .collect();
    assert!(!lines.is_empty(), "expected NDJSON logs, got empty output");
    for field in JSON_LOG_FIELDS {
        assert!(lines[0].get(*field).is_some(), "missing JSON field {field}");
    }
    for secret in ["query-leak", "jwt-leak", "tenant-leak"] {
        assert!(!logs.contains(secret), "log leaked {secret}");
    }
}
