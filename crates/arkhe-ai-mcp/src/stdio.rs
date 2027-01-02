//! Transporte JSON-RPC 2.0 sobre `stdio` (delimitado por quebra de linha) para hosts MCP locais.
//!
//! Em modo `--stdio`, `stdout` é estritamente reservado para quadros JSON-RPC 2.0 válidos
//! (um objeto JSON por linha); diagnósticos operacionais devem ser emitidos apenas em `stderr`.

use std::future::Future;
use std::io;
use std::pin::Pin;

use arkhe_l10n::Locale;
use arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes;
use serde_json::Value;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

use crate::rpc::{handle_rpc_async_value, parse_error_value, RuntimeHttpClient};

/// Limite máximo em bytes de um quadro JSON-RPC 2.0 recebido via `stdio` (1 MiB).
pub const MAX_STDIO_FRAME_BYTES: usize = 1024 * 1024;

/// Código de erro estruturado emitido quando um quadro `stdio` excede [`MAX_STDIO_FRAME_BYTES`].
pub const MCP_FRAME_TOO_LARGE_CODE: &str = "MCP_FRAME_TOO_LARGE";

/// Contrato de transporte JSON-RPC 2.0 delimitado por quebra de linha sobre `stdio`.
pub trait McpStdioTransport: Send + Sync {
    fn run<'a>(
        &'a self,
        runtime: Option<&'a RuntimeHttpClient>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

/// Implementação padrão do transporte MCP sobre `tokio::io::stdin` e `tokio::io::stdout`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdioTransport;

impl McpStdioTransport for StdioTransport {
    fn run<'a>(
        &'a self,
        runtime: Option<&'a RuntimeHttpClient>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let stdin = BufReader::new(tokio::io::stdin());
            let stdout = tokio::io::stdout();
            serve_stdio(stdin, stdout, runtime).await
        })
    }
}

/// Executa o loop JSON-RPC 2.0 em `stdin`/`stdout` até EOF em `stdin`.
pub async fn run_stdio(runtime: Option<&RuntimeHttpClient>) -> io::Result<()> {
    StdioTransport.run(runtime).await
}

/// Processa quadros JSON-RPC 2.0 delimitados por `\n` de `reader` e grava respostas em `writer`.
///
/// Suporta dualidade de handshake MCP em `stdio`:
/// - Era `2026-07-28`: método `server/discover` aceito diretamente sem exigir `initialize` prévio.
/// - Eras legadas `2025-03-26` / `2024-11-05`: handshake `initialize` + `notifications/initialized`.
///
/// Notificações JSON-RPC sem campo `id` (ex.: `notifications/initialized`) não emitem resposta.
/// Quadros maiores que [`MAX_STDIO_FRAME_BYTES`] emitem erro JSON-RPC `-32600`
/// (`MCP_FRAME_TOO_LARGE`) e encerram o loop em modo fail-closed.
pub async fn serve_stdio<R, W>(
    mut reader: R,
    mut writer: W,
    runtime: Option<&RuntimeHttpClient>,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let bytes_read = (&mut reader)
            .take(MAX_STDIO_FRAME_BYTES as u64 + 1)
            .read_until(b'\n', &mut buf)
            .await?;
        if bytes_read == 0 {
            break;
        }
        if buf.len() > MAX_STDIO_FRAME_BYTES {
            tracing::warn!(
                bytes_read = buf.len(),
                max_bytes = MAX_STDIO_FRAME_BYTES,
                error_code = MCP_FRAME_TOO_LARGE_CODE,
                "quadro JSON-RPC em stdio excedeu o limite máximo; encerrando sessão em modo fail-closed"
            );
            let response = serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32600,
                    "message": format!(
                        "Quadro JSON-RPC excedeu o limite máximo de {MAX_STDIO_FRAME_BYTES} bytes."
                    ),
                    "data": {
                        "error_code": MCP_FRAME_TOO_LARGE_CODE,
                        "max_bytes": MAX_STDIO_FRAME_BYTES,
                    }
                }
            });
            let encoded = serde_json::to_string(&response)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
            break;
        }
        let line = std::str::from_utf8(&buf)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match parse_aos_json_c14n_1_bytes(trimmed.as_bytes(), false) {
            Ok(request) => {
                if is_notification(&request) {
                    continue;
                }
                handle_rpc_async_value(&request, runtime).await
            }
            Err(_) => parse_error_value(Locale::active()),
        };

        let encoded = serde_json::to_string(&response)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }
    Ok(())
}

fn is_notification(request: &Value) -> bool {
    request.is_object()
        && request.get("id").is_none()
        && request.get("method").and_then(Value::as_str).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn serve_stdio_handles_roundtrip_notifications_and_parse_errors() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\n",
            "\n",
            "   \n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{invalid json\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n"
        );
        let reader = BufReader::new(Cursor::new(input.as_bytes()));
        let mut output = Vec::new();

        serve_stdio(reader, &mut output, None).await.unwrap();

        let stdout = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 4, "saída inesperada em stdio: {lines:?}");

        let init: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");

        let list: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(list["id"], 2);
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 6);
        assert!(tools.iter().any(|t| t["name"] == "arkhe_evidence_get"));
        assert!(tools.iter().any(|t| t["name"] == "arkhe_usf_status"));
        assert!(!tools.iter().any(|t| t["name"] == "arkhe_get_evidence"));

        let parse_err: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(parse_err["error"]["code"], -32700);
        assert_eq!(parse_err["error"]["data"]["error_code"], "MCP_PARSE_ERROR");

        let ping: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(ping["id"], 3);
        assert_eq!(ping["result"], serde_json::json!({}));
    }

    #[tokio::test]
    async fn serve_stdio_rejects_oversized_frame_fail_closed() {
        // Caso 1: quadro válido, seguido de quadro acima de MAX_STDIO_FRAME_BYTES,
        // seguido de outro ping válido que NÃO pode ser processado (fail-closed).
        let mut input = Vec::new();
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":\"");
        input.resize(input.len() + MAX_STDIO_FRAME_BYTES + 64, b'a');
        input.extend_from_slice(b"\"}\n");
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n");

        let reader = BufReader::new(Cursor::new(input));
        let mut output = Vec::new();
        serve_stdio(reader, &mut output, None).await.unwrap();

        let stdout = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "apenas o ping inicial e o erro MCP_FRAME_TOO_LARGE devem ser emitidos: {lines:?}"
        );

        let first_ping: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first_ping["id"], 1);
        assert_eq!(first_ping["result"], serde_json::json!({}));

        let err_frame: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(err_frame["jsonrpc"], "2.0");
        assert!(err_frame["id"].is_null());
        assert_eq!(err_frame["error"]["code"], -32600);
        assert_eq!(
            err_frame["error"]["data"]["error_code"],
            MCP_FRAME_TOO_LARGE_CODE
        );
        assert_eq!(
            err_frame["error"]["data"]["max_bytes"],
            MAX_STDIO_FRAME_BYTES
        );

        // Caso 2: stream excedente sem delimitador '\n' também deve ser interrompido em modo fail-closed.
        let unbounded = vec![b'x'; MAX_STDIO_FRAME_BYTES + 128];
        let reader_no_nl = BufReader::new(Cursor::new(unbounded));
        let mut output_no_nl = Vec::new();
        serve_stdio(reader_no_nl, &mut output_no_nl, None)
            .await
            .unwrap();

        let stdout_no_nl = String::from_utf8(output_no_nl).unwrap();
        let lines_no_nl: Vec<&str> = stdout_no_nl.lines().collect();
        assert_eq!(lines_no_nl.len(), 1);
        let err_no_nl: Value = serde_json::from_str(lines_no_nl[0]).unwrap();
        assert_eq!(err_no_nl["error"]["code"], -32600);
        assert_eq!(
            err_no_nl["error"]["data"]["error_code"],
            MCP_FRAME_TOO_LARGE_CODE
        );
    }

    #[tokio::test]
    async fn serve_stdio_rejects_duplicate_json_keys_fail_closed() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"method\":\"initialize\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"arkhe_status\",\"name\":\"arkhe_usf_status\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"arkhe_usf_status\",\"arguments\":{\"path\":\"/etc\",\"path\":\"/var\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}\n"
        );
        let reader = BufReader::new(Cursor::new(input.as_bytes()));
        let mut output = Vec::new();

        serve_stdio(reader, &mut output, None).await.unwrap();

        let stdout = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(
            lines.len(),
            5,
            "todos os 4 quadros com chaves duplicadas devem emitir erro -32700 e o ping válido deve seguir: {lines:?}"
        );

        for (idx, context) in [
            (0, "chaves duplicadas na raiz"),
            (1, "chaves duplicadas em params.name"),
            (2, "chaves duplicadas em params.arguments"),
            (3, "chaves duplicadas em notificação"),
        ] {
            let err_resp: Value = serde_json::from_str(lines[idx]).unwrap();
            assert_eq!(err_resp["jsonrpc"], "2.0", "{context}: {err_resp}");
            assert!(
                err_resp["id"].is_null(),
                "erro de parsing estrito deve emitir id null ({context}): {err_resp}"
            );
            assert!(
                err_resp.get("result").is_none(),
                "payload com chave duplicada não pode despachar ferramenta ({context}): {err_resp}"
            );
            assert_eq!(
                err_resp["error"]["code"], -32700,
                "esperado código JSON-RPC -32700 ({context}): {err_resp}"
            );
            assert_eq!(
                err_resp["error"]["data"]["error_code"], "MCP_PARSE_ERROR",
                "esperado error_code sanitizado MCP_PARSE_ERROR ({context}): {err_resp}"
            );
        }

        let ping: Value = serde_json::from_str(lines[4]).unwrap();
        assert_eq!(ping["id"], 4);
        assert_eq!(ping["result"], serde_json::json!({}));
    }

    #[tokio::test]
    async fn serve_stdio_supports_2026_07_28_server_discover_without_initialize_and_blocks_roots() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"roots/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"server/discover\",\"params\":{\"roots\":[\"file:///\"]}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n"
        );
        let reader = BufReader::new(Cursor::new(input.as_bytes()));
        let mut output = Vec::new();

        serve_stdio(reader, &mut output, None).await.unwrap();

        let stdout = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 4, "saída inesperada em stdio: {lines:?}");

        let discover: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(discover["id"], 1);
        assert_eq!(discover["result"]["protocolVersion"], "2026-07-28");
        assert!(discover["result"]["capabilities"].get("roots").is_none());

        let roots_list: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(roots_list["id"], 2);
        assert_eq!(roots_list["error"]["code"], -32601);
        assert_eq!(
            roots_list["error"]["data"]["error_code"],
            "MCP_ROOTS_DEPRECATED_FAIL_CLOSED"
        );

        let roots_param: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(roots_param["id"], 3);
        assert_eq!(roots_param["error"]["code"], -32602);
        assert_eq!(
            roots_param["error"]["data"]["error_code"],
            "MCP_ROOTS_DEPRECATED_FAIL_CLOSED"
        );

        let legacy_init: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(legacy_init["id"], 4);
        assert_eq!(legacy_init["result"]["protocolVersion"], "2024-11-05");
    }
}
