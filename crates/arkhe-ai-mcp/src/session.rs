//! Gerenciamento do ciclo de vida de sessões Streamable HTTP (`Mcp-Session-Id`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Nome canônico do cabeçalho HTTP de sessão Streamable HTTP da especificação MCP 2025-03-26.
pub const MCP_SESSION_ID_HEADER: &str = "Mcp-Session-Id";

/// Metadados de uma sessão MCP ativa negociada via `POST /mcp` (`initialize`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSession {
    pub id: String,
    pub protocol_version: String,
    pub created_at_epoch_secs: u64,
}

/// Contrato de armazenamento de sessões Streamable HTTP do servidor MCP.
pub trait McpSessionStore: Send + Sync {
    /// Cria e registra uma nova sessão para a versão de protocolo negociada.
    fn create_session(&self, protocol_version: String) -> McpSession;

    /// Recupera uma sessão ativa pelo seu `Mcp-Session-Id`.
    fn get_session(&self, session_id: &str) -> Option<McpSession>;

    /// Remove uma sessão ativa e retorna `true` se ela existia.
    fn delete_session(&self, session_id: &str) -> bool;

    /// Verifica se o `Mcp-Session-Id` informado corresponde a uma sessão ativa.
    fn session_exists(&self, session_id: &str) -> bool {
        self.get_session(session_id).is_some()
    }
}

/// Armazenamento em memória para sessões Streamable HTTP de nó único.
#[derive(Debug, Default)]
pub struct InMemorySessionStore {
    sessions: RwLock<HashMap<String, McpSession>>,
    counter: AtomicU64,
}

impl InMemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_session_id(&self) -> (String, u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-ai-mcp:session:v1:");
        hasher.update(&pid.to_le_bytes());
        hasher.update(&now.as_nanos().to_le_bytes());
        hasher.update(&seq.to_le_bytes());
        let digest = hasher.finalize().to_hex();
        let id = digest[..32].to_string();
        (id, now.as_secs())
    }
}

impl McpSessionStore for InMemorySessionStore {
    fn create_session(&self, protocol_version: String) -> McpSession {
        let (id, created_at_epoch_secs) = self.next_session_id();
        let session = McpSession {
            id: id.clone(),
            protocol_version,
            created_at_epoch_secs,
        };
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(id, session.clone());
        }
        session
    }

    fn get_session(&self, session_id: &str) -> Option<McpSession> {
        self.sessions
            .read()
            .ok()
            .and_then(|guard| guard.get(session_id).cloned())
    }

    fn delete_session(&self, session_id: &str) -> bool {
        self.sessions
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(session_id))
            .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_session_store_creates_queries_and_deletes_sessions() {
        let store = InMemorySessionStore::new();
        let first = store.create_session("2025-03-26".to_string());
        let second = store.create_session("2024-11-05".to_string());

        assert_ne!(first.id, second.id);
        assert_eq!(first.id.len(), 32);
        assert!(store.session_exists(&first.id));
        assert_eq!(
            store.get_session(&first.id).map(|s| s.protocol_version),
            Some("2025-03-26".to_string())
        );

        assert!(store.delete_session(&first.id));
        assert!(!store.session_exists(&first.id));
        assert!(!store.delete_session(&first.id));
        assert!(store.session_exists(&second.id));
    }
}
