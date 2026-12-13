pub mod entry;
pub mod recovery;
pub mod rotation;

pub use entry::WalEntry;
pub use recovery::recover;
pub use rotation::WalConfig;

use std::fs::File;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom};
use std::path::PathBuf;

pub struct WriteAheadLog {
    config: WalConfig,
    active_index: usize,
    active_file: Option<File>,
    entry_count: usize,
}

impl WriteAheadLog {
    pub fn open(config: WalConfig) -> std::io::Result<Self> {
        std::fs::create_dir_all(&config.dir)?;
        let mut wal = Self {
            config,
            active_index: 0,
            active_file: None,
            entry_count: 0,
        };
        let indices = wal.discover_segments()?;
        if indices.is_empty() {
            wal.rotate_if_needed(0)?;
        } else {
            let mut last_index = 0;
            let mut last_entry_count = 0;
            for idx in indices {
                let path = wal.segment_path(idx);
                let payloads = recovery::recover(&path)?;
                last_index = idx;
                last_entry_count = payloads.len();
            }
            wal.rotate_if_needed(last_index)?;
            wal.entry_count = last_entry_count;
        }
        Ok(wal)
    }

    fn segment_path(&self, index: usize) -> PathBuf {
        self.config.dir.join(format!("wal.{}", index))
    }

    fn discover_segments(&self) -> std::io::Result<Vec<usize>> {
        let mut indices = Vec::new();
        for entry in std::fs::read_dir(&self.config.dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(suffix) = name.strip_prefix("wal.") else {
                continue;
            };
            if let Ok(index) = suffix.parse::<usize>() {
                if index.to_string() == suffix {
                    indices.push(index);
                }
            }
        }
        indices.sort_unstable();
        Ok(indices)
    }

    fn rotate_if_needed(&mut self, target_index: usize) -> std::io::Result<()> {
        let path = self.segment_path(target_index);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        #[cfg(unix)]
        {
            File::open(&self.config.dir)?.sync_all()?;
        }
        self.active_file = Some(file);
        self.active_index = target_index;
        Ok(())
    }

    pub fn append(&mut self, payload: &[u8]) -> std::io::Result<()> {
        if self.entry_count >= self.config.max_entries_per_segment {
            self.entry_count = 0;
            self.rotate_if_needed(self.active_index + 1)?;
        }

        let entry = WalEntry::new(payload.to_vec());
        if let Some(file) = &mut self.active_file {
            file.seek(SeekFrom::End(0))?;
            entry.serialize(file)?;
            if self.config.sync_on_append {
                file.sync_all()?;
            }
            self.entry_count += 1;
        }
        Ok(())
    }

    pub fn recover(&mut self) -> std::io::Result<Vec<Vec<u8>>> {
        let mut valid_payloads = Vec::new();
        for idx in self.discover_segments()? {
            let path = self.segment_path(idx);
            let payloads = recovery::recover(&path)?;
            valid_payloads.extend(payloads);
        }
        Ok(valid_payloads)
    }
}
