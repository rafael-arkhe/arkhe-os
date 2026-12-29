use arkhe_os_core::telemetry::instrument;
use axum::{routing::get, Router};

#[tokio::test]
async fn arkhe_os_telemetry_traceparent_and_metrics_avoid_secret_leaks() {
    let app = arkhe_observability::apply_http_metrics_layer(
        instrument(
            Router::new()
                .route(
                    "/status",
                    get(|| async {
                        tracing::info!(event = "status_checked", "ok");
                        "OK"
                    }),
                )
                .route(
                    "/metrics",
                    get(|| async { arkhe_observability::render_metrics() }),
                ),
        ),
        "arkhe-os-core",
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{addr}/status?secret=query-leak"))
        .header("authorization", "Bearer jwt-leak")
        .header("x-tenant-id", "tenant-leak")
        .header(
            "traceparent",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let metrics_resp = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), 200);
    let text = metrics_resp.text().await.unwrap();
    assert!(text.contains("http_requests_total"));
    for secret in ["query-leak", "jwt-leak", "tenant-leak"] {
        assert!(!text.contains(secret), "metric leaked {secret}");
    }

    server.abort();
}
