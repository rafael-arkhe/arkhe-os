//! Transporte `stdio` JSON-RPC 2.0 delimitado por quebra de linha para hosts MCP locais.

use crate::rpc::{handle_rpc_async, handle_rpc_async_value, RuntimeHttpClient};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Executa o loop JSON-RPC 2.0 delimitado por quebra de linha sobre `reader`/`writer`.
///
/// Regras do transporte MCP `stdio`:
/// - Linhas vazias ou compostas apenas por espaços são ignoradas.
/// - Notificações JSON-RPC (objetos com `"method"` e sem `"id"`) são aceitas sem emitir resposta em `stdout`.
/// - Respostas JSON-RPC são serializadas em linha única (sem quebras de linha embutidas) seguidas de `\n` e `flush`.
/// - Encerra com `Ok(())` ao atingir EOF em `reader`.
pub async fn run_stdio<R, W>(
    mut reader: R,
    mut writer: W,
    runtime: Option<&RuntimeHttpClient>,
) -> std::io::Result<()>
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
                // Notificações JSON-RPC 2.0 não possuem campo `id` e não devem receber resposta.
                if request.is_object()
                    && request.get("id").is_none()
                    && request.get("method").is_some()
                {
                    continue;
                }
                handle_rpc_async_value(&request, runtime).await.to_string()
            }
            Err(_) => handle_rpc_async(trimmed, runtime).await,
        };

        writer.write_all(response.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn run_stdio_handles_roundtrip_notifications_blank_lines_and_parse_errors() {
        let input = concat!(
            "\n",
            "   \n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n",
            "{invalid json\n",
        );

        let reader = BufReader::new(input.as_bytes());
        let mut output = Vec::new();
        run_stdio(reader, &mut output, None).await.unwrap();

        let text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);

        let init: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["serverInfo"]["name"], "arkhe-os");

        let list: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(list["id"], 2);
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        assert!(tools.iter().any(|t| t["name"] == "arkhe_evidence_get"));
        assert!(!tools.iter().any(|t| t["name"] == "arkhe_get_evidence"));

        let ping: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(ping["id"], 3);
        assert_eq!(ping["result"], serde_json::json!({}));

        let parse_err: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(parse_err["id"], Value::Null);
        assert_eq!(parse_err["error"]["code"], -32700);
        assert_eq!(parse_err["error"]["data"]["error_code"], "MCP_PARSE_ERROR");
    }
}
