//! Transporte JSON-RPC 2.0 sobre `stdio` (delimitado por quebra de linha) para hosts MCP locais.
//!
//! Em modo `--stdio`, `stdout` é estritamente reservado para quadros JSON-RPC 2.0 válidos
//! (um objeto JSON por linha); diagnósticos operacionais devem ser emitidos apenas em `stderr`.

use std::future::Future;
use std::io;
use std::pin::Pin;

use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::rpc::{handle_rpc_async_value, RuntimeHttpClient};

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
/// Notificações JSON-RPC sem campo `id` (ex.: `notifications/initialized`) não emitem resposta.
pub async fn serve_stdio<R, W>(
    mut reader: R,
    mut writer: W,
    runtime: Option<&RuntimeHttpClient>,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(request) => {
                if is_notification(&request) {
                    continue;
                }
                handle_rpc_async_value(&request, runtime).await
            }
            Err(_) => {
                let raw = crate::rpc::handle_rpc(trimmed);
                serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32700,
                            "message": "Erro ao analisar JSON-RPC.",
                            "data": {"error_code": "MCP_PARSE_ERROR"}
                        }
                    })
                })
            }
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
        assert_eq!(tools.len(), 5);
        assert!(tools.iter().any(|t| t["name"] == "arkhe_evidence_get"));
        assert!(!tools.iter().any(|t| t["name"] == "arkhe_get_evidence"));

        let parse_err: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(parse_err["error"]["code"], -32700);
        assert_eq!(parse_err["error"]["data"]["error_code"], "MCP_PARSE_ERROR");

        let ping: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(ping["id"], 3);
        assert_eq!(ping["result"], serde_json::json!({}));
    }
}
