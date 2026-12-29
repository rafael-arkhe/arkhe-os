use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub sync_on_append: bool,
    pub max_entries_per_segment: usize,
}

impl WalConfig {
    /// Constrói uma configuração padrão do WAL apontando para `dir` com `sync_on_append = true`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            ..Self::default()
        }
    }

    /// Mapeia `max_entries_per_segment` para o limite de páginas do `PRAGMA wal_autocheckpoint`.
    pub fn wal_autocheckpoint_pages(&self) -> u32 {
        self.max_entries_per_segment.clamp(1, i32::MAX as usize) as u32
    }
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("wal_data"),
            sync_on_append: true,
            max_entries_per_segment: 1000,
        }
    }
}
