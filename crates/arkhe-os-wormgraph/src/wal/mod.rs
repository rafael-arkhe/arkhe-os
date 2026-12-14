pub mod entry;
pub mod recovery;
pub mod rotation;

pub use entry::WalEntry;
pub use recovery::recover;
pub use rotation::WalConfig;

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub struct WriteAheadLog {
    config: WalConfig,
    active_index: usize,
    active_file: Option<File>,
    entry_count: usize,
    _lock_file: File,
}

impl WriteAheadLog {
    pub fn open(config: WalConfig) -> std::io::Result<Self> {
        let (wal, _) = Self::open_and_recover(config)?;
        Ok(wal)
    }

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

        let lock_path = config.dir.join("wal.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        lock_file.try_lock().map_err(|err| match err {
            TryLockError::WouldBlock => std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!(
                    "WAL em '{}' já está bloqueado por outro manipulador ou processo",
                    config.dir.display()
                ),
            ),
            TryLockError::Error(io_err) => io_err,
        })?;

        let mut wal = Self {
            config,
            active_index: 0,
            active_file: None,
            entry_count: 0,
            _lock_file: lock_file,
        };
        let indices = wal.discover_segments()?;
        let mut recovered = Vec::new();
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
                recovered.extend(payloads);
            }
            wal.rotate_if_needed(last_index)?;
            wal.entry_count = last_entry_count;
        }
        Ok((wal, recovered))
    }

    /// Retorna o caminho do arquivo SQLite subjacente (`<dir>/wormgraph.db`).
    pub fn db_path(&self) -> &Path {
        &self.db_path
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
        let is_rotation = self.active_file.is_some();
        if let Some(outgoing) = &mut self.active_file {
            outgoing.sync_all()?;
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
        if self.entry_count >= self.config.max_entries_per_segment {
            self.rotate_if_needed(self.active_index + 1)?;
            self.entry_count = 0;
        }

        let entry = WalEntry::new(payload.to_vec());
        let mut frame = Vec::with_capacity(8 + entry.payload.len());
        entry.serialize(&mut frame)?;

        if let Some(file) = &mut self.active_file {
            let pre_write_offset = file.seek(SeekFrom::End(0))?;
            let write_result = (|| -> std::io::Result<()> {
                file.write_all(&frame)?;
                if self.config.sync_on_append {
                    file.sync_all()?;
                }
                Ok(())
            })();

            if let Err(err) = write_result {
                let _ = file.set_len(pre_write_offset);
                let _ = file.seek(SeekFrom::Start(pre_write_offset));
                let _ = file.sync_all();
                return Err(err);
            }

            self.entry_count += 1;
        }

        #[cfg(unix)]
        {
            std::fs::File::open(&backup_dir)?.sync_all()?;
            std::fs::File::open(&self.config.dir)?.sync_all()?;
        }

        Ok(())
    }

    pub fn append(&mut self, payload: &[u8]) -> io::Result<()> {
        let checksum = i64::from(WalEntry::compute_checksum(payload));
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| io::Error::other("mutex da conexão SQLite envenenado"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_to_io_err)?;
        tx.execute(
            "INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)",
            params![payload, checksum],
        )
        .map_err(sqlite_to_io_err)?;
        tx.commit().map_err(sqlite_to_io_err)?;
        Ok(())
    }

    pub fn recover(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| io::Error::other("mutex da conexão SQLite envenenado"))?;
        let mut stmt = conn
            .prepare("SELECT payload, checksum FROM wal_entries ORDER BY seq ASC")
            .map_err(sqlite_to_io_err)?;
        let rows = stmt
            .query_map([], |row| {
                let payload: Vec<u8> = row.get(0)?;
                let checksum: i64 = row.get(1)?;
                Ok((payload, checksum))
            })
            .map_err(sqlite_to_io_err)?;

        let mut valid_payloads = Vec::new();
        for row in rows {
            let (payload, checksum_raw) = row.map_err(sqlite_to_io_err)?;
            let checksum = u32::try_from(checksum_raw).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "checksum WAL fora do intervalo u32",
                )
            })?;
            let entry = WalEntry { payload, checksum };
            if !entry.verify() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WAL checksum mismatch",
                ));
            }
            valid_payloads.push(entry.payload);
        }
        Ok(valid_payloads)
    }
}

fn sqlite_to_io_err(err: rusqlite::Error) -> io::Error {
    match &err {
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if matches!(
                ffi_err.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            io::Error::new(io::ErrorKind::WouldBlock, err)
        }
        _ => io::Error::other(err),
    }
}
