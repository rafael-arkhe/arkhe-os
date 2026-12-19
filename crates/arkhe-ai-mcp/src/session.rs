//! Gerenciamento do ciclo de vida de sessões Streamable HTTP (`Mcp-Session-Id`).

use rand::{rngs::SysRng, TryRng};
use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    fn create_session(&self, protocol_version: String) -> Result<McpSession, SessionStoreError>;

    /// Recupera uma sessão ativa pelo seu `Mcp-Session-Id`.
    fn get_session(&self, session_id: &str) -> Option<McpSession>;

    /// Remove uma sessão ativa e retorna `true` se ela existia.
    fn delete_session(&self, session_id: &str) -> bool;

    /// Verifica se o `Mcp-Session-Id` informado corresponde a uma sessão ativa.
    fn session_exists(&self, session_id: &str) -> bool {
        self.get_session(session_id).is_some()
    }
}

#[derive(Debug, Clone)]
struct SessionEntry {
    session: McpSession,
    last_accessed: Instant,
}

/// Armazenamento em memória para sessões Streamable HTTP de nó único com limite de capacidade e TTL ocioso.
#[derive(Debug, Default)]
pub struct InMemorySessionStore {
    sessions: RwLock<HashMap<String, SessionEntry>>,
    config: SessionConfig,
}

impl InMemorySessionStore {
    pub fn new() -> Self {
        Self::with_config(SessionConfig::default())
    }

    pub fn with_config(config: SessionConfig) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            config,
        }
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    fn is_expired(&self, last_accessed: Instant, now: Instant) -> bool {
        now.saturating_duration_since(last_accessed) >= self.config.idle_ttl
    }

    fn evict_expired_locked(&self, sessions: &mut HashMap<String, SessionEntry>, now: Instant) {
        sessions.retain(|_, entry| !self.is_expired(entry.last_accessed, now));
    }

    fn generate_session_id() -> Result<(String, u64), SessionStoreError> {
        let mut entropy = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut entropy)
            .map_err(|err| SessionStoreError::EntropyFailure(err.to_string()))?;
        let created_at_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Ok((hex::encode(entropy), created_at_epoch_secs))
    }
}

impl McpSessionStore for InMemorySessionStore {
    fn create_session(&self, protocol_version: String) -> Result<McpSession, SessionStoreError> {
        let now = Instant::now();
        let mut guard = self.sessions.write().map_err(|_| {
            SessionStoreError::EntropyFailure("armazenamento de sessões corrompido".to_string())
        })?;
        self.evict_expired_locked(&mut guard, now);

        if guard.len() >= self.config.max_sessions {
            return Err(SessionStoreError::CapacityExceeded {
                max_sessions: self.config.max_sessions,
            });
        }

        let (id, created_at_epoch_secs) = Self::generate_session_id()?;
        let session = McpSession {
            id: id.clone(),
            protocol_version,
            created_at_epoch_secs,
        };
        guard.insert(
            id,
            SessionEntry {
                session: session.clone(),
                last_accessed: now,
            },
        );
        Ok(session)
    }

    fn get_session(&self, session_id: &str) -> Option<McpSession> {
        let now = Instant::now();
        let mut guard = self.sessions.write().ok()?;
        let expired = guard
            .get(session_id)
            .map(|entry| self.is_expired(entry.last_accessed, now))?;
        if expired {
            guard.remove(session_id);
            return None;
        }
        let entry = guard.get_mut(session_id)?;
        entry.last_accessed = now;
        Some(entry.session.clone())
    }

    fn delete_session(&self, session_id: &str) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.sessions.write() else {
            return false;
        };
        match guard.remove(session_id) {
            Some(entry) => !self.is_expired(entry.last_accessed, now),
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn in_memory_session_store_creates_queries_and_deletes_sessions() {
        let store = InMemorySessionStore::new();
        let first = store
            .create_session("2025-03-26".to_string())
            .expect("criação da primeira sessão deve ter sucesso");
        let second = store
            .create_session("2024-11-05".to_string())
            .expect("criação da segunda sessão deve ter sucesso");

        assert_ne!(first.id, second.id);
        assert_eq!(first.id.len(), 64);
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

    #[test]
    fn session_id_uses_csprng_and_evicts_expired() {
        // 1. Verifica que os IDs de sessão possuem 256 bits (64 caracteres hex) gerados por CSPRNG.
        let entropy_store =
            InMemorySessionStore::with_config(SessionConfig::new(64, Duration::from_secs(60)));
        let mut seen = HashSet::new();
        let mut distinct_bytes = HashSet::new();
        for _ in 0..32 {
            let session = entropy_store
                .create_session("2025-03-26".to_string())
                .expect("geração CSPRNG de sessão deve ter sucesso");
            assert_eq!(
                session.id.len(),
                64,
                "Mcp-Session-Id deve possuir 64 caracteres hex (256 bits de entropia)"
            );
            let decoded =
                hex::decode(&session.id).expect("Mcp-Session-Id deve ser hexadecimal válido");
            assert_eq!(decoded.len(), 32);
            for b in decoded {
                distinct_bytes.insert(b);
            }
            assert!(
                seen.insert(session.id),
                "CSPRNG não deve produzir colisões de Mcp-Session-Id"
            );
        }
        assert!(
            distinct_bytes.len() > 128,
            "distribuição de bytes de entropia insuficientemente aleatória: {}",
            distinct_bytes.len()
        );

        // 2. Verifica teto max_sessions e purga automática após idle_ttl.
        let store =
            InMemorySessionStore::with_config(SessionConfig::new(2, Duration::from_millis(40)));
        let s1 = store
            .create_session("2025-03-26".to_string())
            .expect("primeira sessão dentro do limite");
        let s2 = store
            .create_session("2025-03-26".to_string())
            .expect("segunda sessão dentro do limite");

        assert_eq!(
            store.create_session("2025-03-26".to_string()),
            Err(SessionStoreError::CapacityExceeded { max_sessions: 2 }),
            "terceira sessão simultânea deve ser rejeitada pelo teto max_sessions"
        );

        std::thread::sleep(Duration::from_millis(60));

        assert!(
            store.get_session(&s1.id).is_none(),
            "sessão expirada por idle_ttl não deve mais estar acessível"
        );
        assert!(
            !store.session_exists(&s2.id),
            "segunda sessão expirada por idle_ttl deve ser removida"
        );

        let s3 = store
            .create_session("2025-03-26".to_string())
            .expect("após expiração por idle_ttl, capacidade deve ser liberada");
        assert_eq!(s3.id.len(), 64);
        assert!(store.session_exists(&s3.id));
    }
}
