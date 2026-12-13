use arkhe_os_core::http::{build_router, RuntimeProbeState};

#[tokio::main]
async fn main() {
    let probe_state = RuntimeProbeState::new(true);
    let app = build_router(probe_state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("arkhe-os running on port 8080");
    axum::serve(listener, app).await.unwrap();
}
