//! Gerenciamento do ciclo de vida de sessões Streamable HTTP (`Mcp-Session-Id`).

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Nome canônico do cabeçalho HTTP de sessão Streamable HTTP da especificação MCP 2025-03-26.
pub const MCP_SESSION_ID_HEADER: &str = "Mcp-Session-Id";

/// Limite padrão de sessões Streamable HTTP simultâneas em memória.
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

/// Tempo de vida ocioso (TTL) padrão de uma sessão Streamable HTTP em memória (30 minutos).
pub const DEFAULT_SESSION_IDLE_TTL: Duration = Duration::from_secs(30 * 60);

/// Configuração de capacidade máxima e expiração por inatividade do armazenamento de sessões MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    pub max_sessions: usize,
    pub idle_ttl: Duration,
}

impl SessionConfig {
    pub fn new(max_sessions: usize, idle_ttl: Duration) -> Self {
        Self {
            max_sessions,
            idle_ttl,
        }
    }

    /// Constrói configuração de sessão a partir de `ARKHE_MCP_MAX_SESSIONS` e
    /// `ARKHE_MCP_SESSION_IDLE_TTL_SECS`, aplicando padrões seguros quando ausentes.
    pub fn from_env() -> Self {
        let max_sessions = std::env::var("ARKHE_MCP_MAX_SESSIONS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX_SESSIONS);
        let idle_ttl = std::env::var("ARKHE_MCP_SESSION_IDLE_TTL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_SESSION_IDLE_TTL);
        Self {
            max_sessions,
            idle_ttl,
        }
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            idle_ttl: DEFAULT_SESSION_IDLE_TTL,
        }
    }
}

/// Erros retornados pelo armazenamento de sessões Streamable HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStoreError {
    /// Limite máximo de sessões simultâneas atingido após purga de sessões expiradas.
    CapacityExceeded { max_sessions: usize },
    /// Falha ao obter entropia criptográfica do CSPRNG do sistema operacional.
    EntropyFailure(String),
}

impl fmt::Display for SessionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded { max_sessions } => write!(
                f,
                "limite máximo de sessões MCP atingido ({max_sessions} sessões ativas)"
            ),
            Self::EntropyFailure(reason) => {
                write!(
                    f,
                    "falha ao gerar entropia criptográfica para sessão MCP: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for SessionStoreError {}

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
    config: SessionConfig,
}

impl InMemorySessionStore {
    pub fn new() -> Self {
        Self::with_config(SessionConfig::default())
    }

    pub fn with_config(config: SessionConfig) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            counter: AtomicU64::new(0),
            config,
        }
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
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
