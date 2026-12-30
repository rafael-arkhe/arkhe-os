//! Extractor Axum estrito (`StrictJsonF01`) respaldado pelo plano semântico P9
//! (`arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes`, perfil `AOS-JSON-C14N-1`).
//!
//! Garante rejeição fail-closed na borda HTTP `POST /mcp` contra:
//! - cabeçalho `Content-Type` ausente, duplicado ou distinto de `application/json` (UTF-8);
//! - corpos acima do limite máximo [`MAX_STRICT_JSON_BODY_BYTES`];
//! - bytes UTF-8 inválidos, BOM UTF-8, sintaxe JSON malformada, chaves duplicadas,
//!   strings fora de Unicode 18.0.0 NFC (`REJECTED_NON_NFC_STRING`), números fora do domínio
//!   inteiro seguro `[0..2^53-1]` (negativos, `-0`, decimais, expoentes, `NaN`/`Infinity`) e
//!   profundidade excessiva.

use arkhe_usf::aos_json_c14n_1::{parse_aos_json_c14n_1_bytes, AOS_JSON_C14N_1_PROFILE_ID};
use axum::{
    body::to_bytes,
    extract::{FromRequest, Request},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::rpc::MCP_ERRORS_DOC_URL;

/// Limite máximo em bytes aceito pelo extractor [`StrictJsonF01`] em `POST /mcp` (1 MiB).
pub const MAX_STRICT_JSON_BODY_BYTES: usize = 1024 * 1024;

/// Extractor Axum que desserializa o corpo HTTP como [`serde_json::Value`] usando
/// o parser estrito `AOS-JSON-C14N-1` em vez do `axum::Json` permissivo ou parser legado.
#[derive(Debug, Clone, PartialEq)]
pub struct StrictJsonF01(pub Value);

/// Erro estruturado de rejeição fail-closed emitido por [`StrictJsonF01`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonRejection {
    /// Cabeçalho `Content-Type` ausente, duplicado, inválido ou com charset diferente de UTF-8.
    UnsupportedMediaType { detail: String },
    /// Corpo da requisição excedeu [`MAX_STRICT_JSON_BODY_BYTES`].
    PayloadTooLarge { max_bytes: usize },
    /// Falha de leitura, UTF-8 inválido, erro de sintaxe JSON ou chave duplicada sob F0.1.
    ParseError { detail: String },
}

impl StrictJsonRejection {
    /// Retorna o código HTTP correspondente à rejeição.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::UnsupportedMediaType { .. } => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::ParseError { .. } => StatusCode::BAD_REQUEST,
        }
    }

    /// Constrói o envelope JSON-RPC 2.0 padronizado para a rejeição.
    pub fn into_jsonrpc_value(self) -> Value {
        match self {
            Self::UnsupportedMediaType { detail } => json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32700,
                    "message": format!("FAIL_CLOSED: cabeçalho `Content-Type` inválido: {detail}"),
                    "data": {
                        "error_code": "MCP_UNSUPPORTED_MEDIA_TYPE",
                        "detail": detail,
                        "hint": "Envie o cabeçalho HTTP `Content-Type: application/json` (UTF-8) em `POST /mcp`.",
                        "doc_url": MCP_ERRORS_DOC_URL,
                    }
                }
            }),
            Self::PayloadTooLarge { max_bytes } => json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32600,
                    "message": format!(
                        "FAIL_CLOSED: corpo JSON-RPC excedeu o limite máximo de {max_bytes} bytes."
                    ),
                    "data": {
                        "error_code": "MCP_FRAME_TOO_LARGE",
                        "max_bytes": max_bytes,
                        "hint": "Reduza o tamanho do payload JSON-RPC enviado para `POST /mcp`.",
                        "doc_url": MCP_ERRORS_DOC_URL,
                    }
                }
            }),
            Self::ParseError { detail } => json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32700,
                    "message": format!(
                        "FAIL_CLOSED: payload JSON inválido sob P9 ({AOS_JSON_C14N_1_PROFILE_ID}): {detail}"
                    ),
                    "data": {
                        "error_code": "MCP_PARSE_ERROR",
                        "c14n_profile": AOS_JSON_C14N_1_PROFILE_ID,
                        "detail": detail,
                        "hint": "Envie JSON estrito em UTF-8 Unicode 18.0.0 NFC (AOS-JSON-C14N-1) sem BOM, chaves duplicadas, decimais ou números fora de [0..2^53-1].",
                        "doc_url": MCP_ERRORS_DOC_URL,
                    }
                }
            }),
        }
    }
}

impl IntoResponse for StrictJsonRejection {
    fn into_response(self) -> Response {
        let status = self.status_code();
        (status, Json(self.into_jsonrpc_value())).into_response()
    }
}

/// Valida o cabeçalho HTTP `Content-Type` exigindo `application/json` (com `charset=utf-8` opcional).
fn validate_json_content_type(headers: &HeaderMap) -> Result<(), StrictJsonRejection> {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return Err(StrictJsonRejection::UnsupportedMediaType {
            detail: "cabeçalho `Content-Type` ausente".to_string(),
        });
    };
    if values.next().is_some() {
        return Err(StrictJsonRejection::UnsupportedMediaType {
            detail: "múltiplos cabeçalhos `Content-Type` não são permitidos".to_string(),
        });
    }
    let raw = first
        .to_str()
        .map_err(|_| StrictJsonRejection::UnsupportedMediaType {
            detail: "cabeçalho `Content-Type` contém bytes não-ASCII".to_string(),
        })?;

    let mut segments = raw.split(';');
    let media_type = segments.next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(StrictJsonRejection::UnsupportedMediaType {
            detail: format!(
                "tipo de mídia `{media_type}` não suportado; esperado `application/json`"
            ),
        });
    }

    for param in segments {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let Some((key, val)) = param.split_once('=') else {
            return Err(StrictJsonRejection::UnsupportedMediaType {
                detail: format!("parâmetro `Content-Type` malformado: `{param}`"),
            });
        };
        let key = key.trim();
        let val = val.trim().trim_matches('"');
        if !key.eq_ignore_ascii_case("charset") || !val.eq_ignore_ascii_case("utf-8") {
            return Err(StrictJsonRejection::UnsupportedMediaType {
                detail: format!("parâmetro `Content-Type` não suportado: `{param}` (apenas `charset=utf-8` é aceito)"),
            });
        }
    }

    Ok(())
}

impl<S> FromRequest<S> for StrictJsonF01
where
    S: Send + Sync,
{
    type Rejection = StrictJsonRejection;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        validate_json_content_type(req.headers())?;

        if let Some(content_length) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        {
            if content_length > MAX_STRICT_JSON_BODY_BYTES {
                return Err(StrictJsonRejection::PayloadTooLarge {
                    max_bytes: MAX_STRICT_JSON_BODY_BYTES,
                });
            }
        }

        let bytes = to_bytes(req.into_body(), MAX_STRICT_JSON_BODY_BYTES)
            .await
            .map_err(|err| {
                let msg = err.to_string();
                if msg.contains("length limit") {
                    StrictJsonRejection::PayloadTooLarge {
                        max_bytes: MAX_STRICT_JSON_BODY_BYTES,
                    }
                } else {
                    StrictJsonRejection::ParseError {
                        detail: format!("falha ao ler corpo HTTP: {msg}"),
                    }
                }
            })?;

        let value = parse_aos_json_c14n_1_bytes(&bytes, false).map_err(|err| {
            StrictJsonRejection::ParseError {
                detail: err.to_string(),
            }
        })?;

        Ok(Self(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;

    fn build_req(content_type: Option<&str>, body: impl Into<Body>) -> Request {
        let mut builder = HttpRequest::builder().method("POST").uri("/mcp");
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        builder.body(body.into()).expect("requisição HTTP válida")
    }

    #[tokio::test]
    async fn accepts_valid_strict_json_with_application_json_and_utf8_charset() {
        let req = build_req(
            Some("application/json; charset=utf-8"),
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        );
        let StrictJsonF01(val) = StrictJsonF01::from_request(req, &())
            .await
            .expect("JSON válido deve ser aceito");
        assert_eq!(val["method"], "ping");
        assert_eq!(val["id"], 1);
    }

    #[tokio::test]
    async fn rejects_duplicate_keys_top_level_and_nested_with_400_and_minus_32700() {
        let cases = [
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","method":"initialize"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arkhe_status","name":"arkhe_submit_work"}}"#,
        ];

        for raw in cases {
            let req = build_req(Some("application/json"), raw);
            let err = StrictJsonF01::from_request(req, &())
                .await
                .expect_err("chaves duplicadas devem ser rejeitadas sob F0.1");
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
            let body = err.into_jsonrpc_value();
            assert_eq!(body["jsonrpc"], "2.0");
            assert!(body["id"].is_null());
            assert_eq!(body["error"]["code"], -32700);
            assert_eq!(body["error"]["data"]["error_code"], "MCP_PARSE_ERROR");
        }
    }

    #[tokio::test]
    async fn rejects_missing_or_invalid_content_type_with_415() {
        let invalid_headers: [Option<&str>; 4] = [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("application/json; charset=iso-8859-1"),
        ];

        for ct in invalid_headers {
            let req = build_req(ct, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
            let err = StrictJsonF01::from_request(req, &())
                .await
                .expect_err("Content-Type inválido deve ser rejeitado");
            assert_eq!(err.status_code(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
            let body = err.into_jsonrpc_value();
            assert_eq!(body["error"]["code"], -32700);
            assert_eq!(
                body["error"]["data"]["error_code"],
                "MCP_UNSUPPORTED_MEDIA_TYPE"
            );
        }
    }

    #[tokio::test]
    async fn rejects_invalid_utf8_and_malformed_json_with_400() {
        let invalid_utf8_req = build_req(Some("application/json"), vec![0xff, 0xfe, 0xfd]);
        let err = StrictJsonF01::from_request(invalid_utf8_req, &())
            .await
            .expect_err("UTF-8 inválido deve ser rejeitado");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(err.into_jsonrpc_value()["error"]["code"], -32700);

        let malformed_req = build_req(Some("application/json"), "{malformed");
        let err = StrictJsonF01::from_request(malformed_req, &())
            .await
            .expect_err("JSON malformado deve ser rejeitado");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        let body = err.into_jsonrpc_value();
        assert_eq!(body["error"]["code"], -32700);
        assert_eq!(body["error"]["data"]["error_code"], "MCP_PARSE_ERROR");
    }

    #[tokio::test]
    async fn rejects_oversized_body_with_413() {
        let mut payload = String::with_capacity(MAX_STRICT_JSON_BODY_BYTES + 64);
        payload.push_str(r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":""#);
        payload.extend(std::iter::repeat_n('a', MAX_STRICT_JSON_BODY_BYTES + 16));
        payload.push_str(r#""}"#);

        let req = build_req(Some("application/json"), payload);
        let err = StrictJsonF01::from_request(req, &())
            .await
            .expect_err("corpo acima do limite deve ser rejeitado");
        assert_eq!(err.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = err.into_jsonrpc_value();
        assert_eq!(body["error"]["code"], -32600);
        assert_eq!(body["error"]["data"]["error_code"], "MCP_FRAME_TOO_LARGE");
    }

    #[tokio::test]
    async fn rejects_non_nfc_floats_negatives_and_bom_under_aos_json_c14n_1() {
        let bom_payload =
            b"\xEF\xBB\xBF{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}".to_vec();
        // "cafe\u{0301}" (NFD, não NFC)
        let nfd_payload =
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{\"label\":\"cafe\u{0301}\"}}"
                .as_bytes()
                .to_vec();
        let float_payload =
            br#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{"v":1.5}}"#.to_vec();
        let negative_payload =
            br#"{"jsonrpc":"2.0","id":4,"method":"ping","params":{"v":-1}}"#.to_vec();
        let neg_zero_payload =
            br#"{"jsonrpc":"2.0","id":5,"method":"ping","params":{"v":-0}}"#.to_vec();

        for (label, raw) in [
            ("UTF-8 BOM", bom_payload),
            ("string NFD fora de NFC", nfd_payload),
            ("número decimal", float_payload),
            ("número negativo", negative_payload),
            ("zero negativo -0", neg_zero_payload),
        ] {
            let req = build_req(Some("application/json"), raw);
            let err = StrictJsonF01::from_request(req, &())
                .await
                .expect_err(&format!(
                    "AOS-JSON-C14N-1 deve rejeitar `{label}` em modo fail-closed"
                ));
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST, "{label}");
            let body = err.into_jsonrpc_value();
            assert_eq!(body["error"]["code"], -32700, "{label}");
            assert_eq!(
                body["error"]["data"]["error_code"], "MCP_PARSE_ERROR",
                "{label}"
            );
        }
    }
}
