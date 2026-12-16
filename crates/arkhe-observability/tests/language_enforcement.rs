#![cfg(feature = "axum")]

use arkhe_observability::{instrument_router_with_bearer, PROMETHEUS_CONTENT_TYPE};
use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    routing::get,
    Router,
};
use http_body_util::BodyExt;
use tower::ServiceExt;

#[tokio::test]
async fn language_enforcement_layer_is_attached_and_preserves_metrics_2xx() {
    let app = instrument_router_with_bearer(
        Router::new().route("/health", get(|| async { "ok" })),
        "obs-l10n-test",
        Some("secret-token".to_string()),
    );

    // 401 sem Accept-Language -> pt-BR + Vary: Accept-Language
    let unauth_pt = app
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauth_pt.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_pt
            .headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("pt-BR")
    );
    assert_eq!(
        unauth_pt
            .headers()
            .get(header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some("Accept-Language")
    );
    let body_pt: serde_json::Value =
        serde_json::from_slice(&unauth_pt.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body_pt["message"], "Não autorizado.");

    // 401 com Accept-Language: en-US -> en-US + Vary: Accept-Language
    let unauth_en = app
        .clone()
        .oneshot(
            Request::get("/metrics")
                .header(header::ACCEPT_LANGUAGE, "en-US")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_en.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_en
            .headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("en-US")
    );
    let body_en: serde_json::Value =
        serde_json::from_slice(&unauth_en.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body_en["message"], "Unauthorized.");

    // 404 (falha se LanguageEnforcementLayer for removida do roteador)
    let not_found = app
        .clone()
        .oneshot(Request::get("/does-not-exist").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        not_found
            .headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("pt-BR")
    );
    assert_eq!(
        not_found
            .headers()
            .get(header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some("Accept-Language")
    );

    // 200 /metrics preserva Content-Type Prometheus e corpo intacto
    let ok_metrics = app
        .oneshot(
            Request::get("/metrics")
                .header(header::AUTHORIZATION, "Bearer secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_metrics.status(), StatusCode::OK);
    assert_eq!(
        ok_metrics
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    assert!(ok_metrics.headers().get(header::CONTENT_LANGUAGE).is_none());
}
