pub mod frame;
pub mod http;
pub mod preamble;
pub mod rpc;
pub mod server;

pub mod stdio {
    use crate::rpc::RuntimeHttpClient;
    use tokio::io::{AsyncBufRead, AsyncWrite};

    /// Executa o loop JSON-RPC 2.0 delimitado por quebra de linha sobre `reader`/`writer`.
    pub async fn run_stdio<R, W>(
        _reader: R,
        _writer: W,
        _runtime: Option<&RuntimeHttpClient>,
    ) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "transporte stdio ainda não implementado",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::frame::*;
    use super::preamble::*;

    #[test]
    fn test_mcp_frame_and_preamble() {
        let frame = McpFrame {
            payload: vec![1, 2, 3, 4],
        };
        let encoded = frame.encode();
        assert!(validate_preamble(&encoded));
    }
}
