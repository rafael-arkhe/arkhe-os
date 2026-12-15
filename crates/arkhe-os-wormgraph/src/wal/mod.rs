pub mod checkpoint;
pub mod entry;
pub mod recovery;
pub mod rotation;

pub use checkpoint::WormGraphCheckpoint;
pub use entry::WalEntry;
pub use recovery::recover;
pub use rotation::WalConfig;

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Nome do arquivo de bloqueio exclusivo do diretório WAL.
pub const WAL_LOCK_FILENAME: &str = "wal.lock";
/// Nome do arquivo de checkpoint atômico de proveniência.
pub const CHECKPOINT_FILENAME: &str = "checkpoint.bin";

pub struct WriteAheadLog {
    config: WalConfig,
    active_index: usize,
    active_file: Option<File>,
    entry_count: usize,
    lock_file: File,
    last_synced_segment: Option<usize>,
}

impl Drop for WriteAheadLog {
    fn drop(&mut self) {
        let _ = self.lock_file.unlock();
    }
}

impl WriteAheadLog {
    /// Abre o WAL adquirindo bloqueio exclusivo no diretório e validando segmentos existentes.
    pub fn open(config: WalConfig) -> std::io::Result<Self> {
        let (wal, _) = Self::open_and_recover(config)?;
        Ok(wal)
    }

    /// Abre o WAL com bloqueio exclusivo e recupera em passagem única os payloads
    /// posteriores ao `checkpoint.bin` (ou todos os segmentos quando não há checkpoint).
    pub fn open_and_recover(config: WalConfig) -> std::io::Result<(Self, Vec<Vec<u8>>)> {
        if let Some(archive_dir) = &config.archive_dir {
            if archive_dir == &config.dir {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "archive_dir não pode ser igual ao diretório ativo do WAL",
                ));
            }
        }

        std::fs::create_dir_all(&config.dir)?;
        let lock_file = Self::acquire_dir_lock(&config.dir)?;
        let checkpoint_index =
            checkpoint::read_checkpoint_index(&config.dir.join(CHECKPOINT_FILENAME))?;

        let mut wal = Self {
            config,
            active_index: 0,
            active_file: None,
            entry_count: 0,
            lock_file,
            last_synced_segment: None,
        };

        let indices: Vec<usize> = wal
            .discover_segments()?
            .into_iter()
            .filter(|&idx| checkpoint_index.is_none_or(|ckpt| idx > ckpt))
            .collect();

        if indices.is_empty() {
            let next_index = checkpoint_index.map_or(0, |ckpt| ckpt.saturating_add(1));
            wal.rotate_if_needed(next_index)?;
            wal.entry_count = 0;
            return Ok((wal, Vec::new()));
        }

        let mut recovered = Vec::new();
        let mut last_index = 0;
        let mut last_entry_count = 0;
        for idx in indices {
            let path = wal.segment_path(idx);
            let payloads = recovery::recover(&path)?;
            last_index = idx;
            last_entry_count = payloads.len();
            recovered.extend(payloads);
        }
        wal.rotate_if_needed(last_index)?;
        wal.entry_count = last_entry_count;
        Ok((wal, recovered))
    }

    fn acquire_dir_lock(dir: &Path) -> std::io::Result<File> {
        let lock_path = dir.join(WAL_LOCK_FILENAME);
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        match lock_file.try_lock() {
            Ok(()) => Ok(lock_file),
            Err(TryLockError::WouldBlock) => Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!(
                    "diretório WAL '{}' já está bloqueado por outro processo ({WAL_LOCK_FILENAME})",
                    dir.display()
                ),
            )),
            Err(TryLockError::Error(err)) => Err(err),
        }
    }

    /// Retorna o diretório raiz gerenciado por este WAL.
    pub fn dir(&self) -> &Path {
        &self.config.dir
    }

    /// Retorna a configuração ativa do WAL.
    pub fn config(&self) -> &WalConfig {
        &self.config
    }

    /// Retorna o índice do segmento ativo atual.
    pub fn active_index(&self) -> usize {
        self.active_index
    }

    /// Retorna o número de entradas no segmento ativo atual.
    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Retorna o índice do último segmento sincronizado durante rotação.
    pub fn last_synced_segment(&self) -> Option<usize> {
        self.last_synced_segment
    }

    /// Retorna o caminho completo do arquivo `checkpoint.bin` neste diretório.
    pub fn checkpoint_path(&self) -> PathBuf {
        self.config.dir.join(CHECKPOINT_FILENAME)
    }

    fn segment_path(&self, index: usize) -> PathBuf {
        self.config.dir.join(format!("wal.{}", index))
    }

    fn sync_dir(dir: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            File::open(dir)?.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
        }
        Ok(())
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
            if name == WAL_LOCK_FILENAME || name == CHECKPOINT_FILENAME || name.ends_with(".tmp") {
                continue;
            }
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

    /// Lista os índices de segmentos já selados (estritamente anteriores ao segmento ativo).
    pub fn sealed_segment_indices(&self) -> std::io::Result<Vec<usize>> {
        Ok(self
            .discover_segments()?
            .into_iter()
            .filter(|&idx| idx < self.active_index)
            .collect())
    }

    /// Indica se o número de segmentos selados ou retidos atingiu o limiar de compactação.
    pub fn should_compact(&self) -> std::io::Result<bool> {
        let segments = self.discover_segments()?;
        let sealed_count = segments
            .iter()
            .filter(|&&idx| idx < self.active_index)
            .count();
        let over_compact_threshold = self.config.compact_after_segments > 0
            && sealed_count >= self.config.compact_after_segments;
        let over_retention_limit = self
            .config
            .max_retained_segments
            .is_some_and(|limit| limit > 0 && segments.len() > limit);
        Ok(over_compact_threshold || over_retention_limit)
    }

    /// Sela o segmento ativo (rotacionando se contiver entradas) e retorna o maior índice selado.
    pub fn seal_active_segment(&mut self) -> std::io::Result<Option<usize>> {
        if self.entry_count > 0 {
            let sealed = self.active_index;
            self.rotate_if_needed(sealed + 1)?;
            self.entry_count = 0;
            Ok(Some(sealed))
        } else if self.active_index > 0 {
            Ok(Some(self.active_index - 1))
        } else {
            Ok(None)
        }
    }

    /// Persiste `checkpoint.bin` de forma atômica (arquivo temporário -> `sync_all` -> rename -> sync do diretório).
    pub fn write_checkpoint_atomic(&self, bytes: &[u8]) -> std::io::Result<()> {
        let tmp_path = self.config.dir.join(format!("{CHECKPOINT_FILENAME}.tmp"));
        let final_path = self.checkpoint_path();
        {
            let mut tmp_file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            tmp_file.write_all(bytes)?;
            tmp_file.sync_all()?;
        }
        std::fs::rename(&tmp_path, &final_path)?;
        Self::sync_dir(&self.config.dir)?;
        Ok(())
    }

    /// Remove segmentos selados `wal.<idx>` até `compacted_segment_index`, preservando
    /// o segmento ativo e quaisquer segmentos não compactados.
    pub fn compact_through(&self, compacted_segment_index: usize) -> std::io::Result<Vec<usize>> {
        let mut removed = Vec::new();
        for idx in self.discover_segments()? {
            if idx <= compacted_segment_index && idx < self.active_index {
                std::fs::remove_file(self.segment_path(idx))?;
                removed.push(idx);
            }
        }
        if !removed.is_empty() {
            Self::sync_dir(&self.config.dir)?;
        }
        Ok(removed)
    }

    fn rotate_if_needed(&mut self, target_index: usize) -> std::io::Result<()> {
        let is_rotation = self.active_file.is_some();
        if let Some(outgoing) = &mut self.active_file {
            outgoing.sync_all()?;
            self.last_synced_segment = Some(self.active_index);
        }

        let path = self.segment_path(target_index);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        Self::sync_dir(&self.config.dir)?;
        self.active_file = Some(file);
        self.active_index = target_index;

        if is_rotation {
            self.enforce_retention()?;
        }
        Ok(())
    }

    fn enforce_retention(&self) -> std::io::Result<()> {
        let Some(max_retained) = self.config.max_retained_segments else {
            return Ok(());
        };

        let sealed: Vec<usize> = self
            .discover_segments()?
            .into_iter()
            .filter(|&idx| idx < self.active_index)
            .collect();

        if sealed.len() <= max_retained {
            return Ok(());
        }

        let excess = sealed.len() - max_retained;
        if let Some(archive_dir) = &self.config.archive_dir {
            std::fs::create_dir_all(archive_dir)?;
            for &idx in &sealed[..excess] {
                let src = self.segment_path(idx);
                let dst = archive_dir.join(format!("wal.{idx}"));
                if let Err(err) = std::fs::rename(&src, &dst) {
                    if err.kind() == std::io::ErrorKind::CrossesDevices {
                        std::fs::copy(&src, &dst)?;
                        File::open(&dst)?.sync_all()?;
                        std::fs::remove_file(&src)?;
                    } else {
                        return Err(err);
                    }
                }
            }
            Self::sync_dir(archive_dir)?;
        } else {
            for &idx in &sealed[..excess] {
                let src = self.segment_path(idx);
                std::fs::remove_file(&src)?;
            }
        }

        Self::sync_dir(&self.config.dir)?;
        Ok(())
    }

    pub fn append(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.append_with_writer(payload, |file, buf| file.write_all(buf))
    }

    #[doc(hidden)]
    pub fn append_with_writer<F>(&mut self, payload: &[u8], writer: F) -> std::io::Result<()>
    where
        F: FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
    {
        if self.entry_count >= self.config.max_entries_per_segment {
            self.rotate_if_needed(self.active_index + 1)?;
            self.entry_count = 0;
        }

        let entry = WalEntry::new(payload.to_vec());
        let buf = entry.to_bytes()?;
        if let Some(file) = &mut self.active_file {
            let pre_write_offset = file.seek(SeekFrom::End(0))?;
            let write_res = writer(file, &buf).and_then(|()| {
                if self.config.sync_on_append {
                    file.sync_all()
                } else {
                    Ok(())
                }
            });

            if let Err(err) = write_res {
                let _ = file.set_len(pre_write_offset);
                let _ = file.seek(SeekFrom::Start(pre_write_offset));
                let _ = file.sync_all();
                return Err(err);
            }

            self.entry_count += 1;
        }
        Ok(())
    }

    pub fn recover(&mut self) -> std::io::Result<Vec<Vec<u8>>> {
        let checkpoint_index = checkpoint::read_checkpoint_index(&self.checkpoint_path())?;
        let mut valid_payloads = Vec::new();
        for idx in self.discover_segments()? {
            if checkpoint_index.is_some_and(|ckpt| idx <= ckpt) {
                continue;
            }
            let path = self.segment_path(idx);
            let payloads = recovery::recover(&path)?;
            valid_payloads.extend(payloads);
        }
        Ok(valid_payloads)
    }
}
