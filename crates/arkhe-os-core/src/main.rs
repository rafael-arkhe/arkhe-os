use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_os_core::status::component_status;
use axum::{routing::get, Json, Router};
use std::sync::Arc;

fn default_health_registry() -> Arc<HealthRegistry> {
    let mut registry = HealthRegistry::new("arkhe-os-core").with_check(SyncHealthCheck::new(
        "component_status",
        || {
            component_status()
                .iter()
                .any(|c| c.name == "liveness" && c.state == "UP")
        },
    ));
    if let Ok(ledger_dir) = std::env::var("ARKHE_LEDGER_DIR") {
        registry = registry.with_check(SyncHealthCheck::new("ledger_dir", move || {
            std::path::Path::new(&ledger_dir).is_dir()
        }));
    }
    Arc::new(registry)
}

fn build_app(registry: Arc<HealthRegistry>) -> Router {
    Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/status", get(|| async { Json(component_status()) }))
        .merge(arkhe_health::axum::router(registry))
}

#[tokio::main]
async fn main() {
    let app = build_app(default_health_registry());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("arkhe-os running on port 8080");
    axum::serve(listener, app).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[tokio::test]
    async fn healthz_readyz_and_legacy_health_behave_as_expected() {
        let dep_ok = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&dep_ok);
        let registry = Arc::new(HealthRegistry::new("arkhe-os-core").with_check(
            SyncHealthCheck::new("component_status", move || flag.load(Ordering::SeqCst)),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_app(registry);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let legacy = http_get(addr, "/health").await;
        assert!(legacy.starts_with("HTTP/1.1 200"));
        assert!(legacy.ends_with("OK"));

        let live = http_get(addr, "/healthz").await;
        assert!(live.starts_with("HTTP/1.1 200"));

        let ready = http_get(addr, "/readyz").await;
        assert!(ready.starts_with("HTTP/1.1 200"));
        assert!(ready.contains("\"ready\":true"));

        dep_ok.store(false, Ordering::SeqCst);
        let degraded = http_get(addr, "/readyz").await;
        assert!(degraded.starts_with("HTTP/1.1 503"));
        assert!(degraded.contains("\"ready\":false"));
        assert!(degraded.contains("\"component_status\":\"unavailable\""));

        let still_live = http_get(addr, "/healthz").await;
        assert!(still_live.starts_with("HTTP/1.1 200"));

        server.abort();
    }
}
