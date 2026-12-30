//! Auxiliares compartilhados de teste autenticado para os endpoints HTTP de telemetria
//! do `arkhe-os-core`.
//!
//! Este módulo é exposto apenas sob a feature opt-in `test-support` (desabilitada por padrão
//! e nunca ativada em binários de produção) para evitar drift entre o contrato Bearer fail-closed
//! de telemetria e as suítes de integração de crates consumidores.

use crate::http::RuntimeProbeState;
use crate::status::NodeTelemetry;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Token Bearer determinístico de teste com pelo menos 32 bytes e sem espaços em branco.
pub const TEST_TELEMETRY_TOKEN: &str = "telemetry-inbound-bearer-token-32-bytes-minimum-val";

/// Constrói um [`RuntimeProbeState`] pronto (`ready = true`) com a telemetria informada e o
/// token Bearer de teste configurado, retornando o par `(estado, token)`.
pub fn probe_state_with_test_token(telemetry: NodeTelemetry) -> (RuntimeProbeState, &'static str) {
    let state = RuntimeProbeState::new(true)
        .with_telemetry(telemetry)
        .with_telemetry_token(TEST_TELEMETRY_TOKEN)
        .expect("token de teste padrão deve satisfazer validate_telemetry_token");
    (state, TEST_TELEMETRY_TOKEN)
}

/// Executa uma requisição HTTP/1.1 `GET` contra um servidor de telemetria local do `arkhe-os-core`,
/// enviando opcionalmente o cabeçalho `Authorization: Bearer <token>`, e retorna `(status, json)`.
pub async fn get_telemetry_json(
    addr: SocketAddr,
    path: &str,
    bearer: Option<&str>,
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("falha ao conectar ao servidor HTTP do arkhe-os-core");
    let auth_line = bearer
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth_line}Connection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("falha ao enviar requisição HTTP");
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .await
        .expect("falha ao ler resposta HTTP");
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .expect("resposta HTTP sem separador de cabeçalho");
    let status: u16 = head
        .lines()
        .next()
        .expect("linha de status HTTP ausente")
        .split_whitespace()
        .nth(1)
        .expect("código HTTP ausente")
        .parse()
        .expect("código HTTP inválido");
    let json: serde_json::Value = serde_json::from_str(body.trim()).expect("corpo JSON inválido");
    (status, json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{build_router, serve};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_support_helpers_cover_503_401_and_200_telemetry_contract() {
        // Sem token configurado -> 503 fail-closed.
        let unconfigured_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unconfigured_addr = unconfigured_listener.local_addr().unwrap();
        let unconfigured_app = build_router(RuntimeProbeState::new(true));
        let unconfigured_server = tokio::spawn(async move {
            let _ = serve(unconfigured_listener, unconfigured_app).await;
        });

        let (status_503, body_503) = get_telemetry_json(unconfigured_addr, "/status", None).await;
        assert_eq!(status_503, 503);
        assert_eq!(body_503["error"], "TELEMETRY_AUTH_UNCONFIGURED");
        unconfigured_server.abort();

        // Com token de teste configurado -> 401 sem/com token incorreto e 200 com token válido.
        let (probe_state, token) = probe_state_with_test_token(NodeTelemetry::default());
        assert!(probe_state.has_telemetry_token());
        assert_eq!(probe_state.telemetry_token(), Some(token));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state);
        let server = tokio::spawn(async move {
            let _ = serve(listener, app).await;
        });

        let (status_missing, body_missing) = get_telemetry_json(addr, "/status", None).await;
        assert_eq!(status_missing, 401);
        assert_eq!(body_missing["error"], "AUTH_REQUIRED");

        let (status_wrong, body_wrong) =
            get_telemetry_json(addr, "/status", Some("wrong-token-value-1234567890123456")).await;
        assert_eq!(status_wrong, 401);
        assert_eq!(body_wrong["error"], "AUTH_REQUIRED");

        let (status_ok, body_ok) = get_telemetry_json(addr, "/status", Some(token)).await;
        assert_eq!(status_ok, 200);
        assert!(body_ok.is_array());

        server.abort();
    }
}
