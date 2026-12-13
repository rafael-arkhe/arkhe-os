use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub sync_on_append: bool,
    pub max_entries_per_segment: usize,
    /// Número máximo de segmentos retidos antes de acionar compactação.
    pub max_retained_segments: usize,
    /// Número de segmentos selados a partir do qual a compactação deve ser acionada.
    pub compact_after_segments: usize,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("wal_data"),
            sync_on_append: true,
            max_entries_per_segment: 1000,
            max_retained_segments: 16,
            compact_after_segments: 8,
        }
    }
}
