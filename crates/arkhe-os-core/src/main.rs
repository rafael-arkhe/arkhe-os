use arkhe_os_core::status::component_status;
use axum::{routing::get, Json, Router};

fn router() -> Router {
    arkhe_telemetry::instrument(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route("/status", get(|| async { Json(component_status()) })),
    )
}

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("arkhe-os", "info,arkhe_os=info")
        .await
        .expect("telemetry init");
    let app = router();
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    tracing::info!(addr = "0.0.0.0:8080", "arkhe-os listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await
        .unwrap();
    telemetry.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exposes_metrics_and_handles_traceparent_without_leaking_query() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router()).await.unwrap();
        });

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/health?secret_token=do_not_leak"))
            .header(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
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
        let body = metrics_resp.text().await.unwrap();
        assert!(
            body.contains("axum_http_requests"),
            "expected Prometheus HTTP metrics, got: {body}"
        );
        assert!(
            !body.contains("secret_token") && !body.contains("do_not_leak"),
            "query string leaked into Prometheus metrics: {body}"
        );
    }
}
