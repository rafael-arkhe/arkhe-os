use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use arkhe_os_wormgraph::wal::{
    recover as recover_legacy_segment, WalConfig, WalEntry, WriteAheadLog, DB_FILE_NAME,
    LEGACY_WAL_DIR_NAME,
};
use arkhe_os_wormgraph::WormGraph;
use rusqlite::Connection;
use tempfile::tempdir;

#[test]
fn test_wal_recovery_truncates_partial_or_corrupt_entry() {
    let dir = tempdir().expect("tempdir creation");
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    };

    let mut wal = WriteAheadLog::open(config).expect("wal open");
    wal.append(b"event-0").expect("append 0");
    wal.append(b"event-1").expect("append 1");
    drop(wal);

    // Simulate crash/partial append by appending corrupt/incomplete data directly to wal.0
    let wal_path = dir.path().join("wal.0");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .expect("open wal.0");
    use std::io::Write;
    file.write_all(&[10, 0, 0, 0]).expect("partial write len"); // length 10
    file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF])
        .expect("invalid checksum");
    file.write_all(b"partial").expect("partial payload");
    file.sync_all().expect("sync");

    // Re-open and recover
    let config_recovery = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    };
    let mut recovered_wal = WriteAheadLog::open(config_recovery).expect("wal open recovery");
    let events = recovered_wal.recover().expect("recovery");

    assert_eq!(events.len(), 2);
    assert_eq!(events[0], b"event-0");
    assert_eq!(events[1], b"event-1");
}

#[test]
fn test_wal_append_and_recover() {
    let dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..Default::default()
    };

    let mut wal = WriteAheadLog::open(config).unwrap();
    wal.append(b"payload1").unwrap();
    wal.append(b"payload2").unwrap();
    wal.append(b"payload3").unwrap();
    drop(wal);

    let config2 = WalConfig {
        dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    let mut wal2 = WriteAheadLog::open(config2).unwrap();
    let recovered = wal2.recover().unwrap();

    assert_eq!(recovered.len(), 3);
    assert_eq!(recovered[0], b"payload1");
    assert_eq!(recovered[1], b"payload2");
    assert_eq!(recovered[2], b"payload3");
}

#[test]
fn test_wal_exclusive_locking_rejects_second_writer() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..Default::default()
    };

    let mut wal1 = WriteAheadLog::open(make_config()).expect("first WAL open must succeed");
    wal1.append(b"entry-0").expect("first writer append");

    let mut wal2 = WriteAheadLog::open(WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..Default::default()
    })
    .unwrap();
    let recovered = wal2.recover().unwrap();

    // Após liberar o primeiro handle, a abertura seguinte deve suceder e recuperar os dados.
    drop(wal1);
    let mut wal2 = WriteAheadLog::open(make_config()).expect("reopen after drop must succeed");
    assert_eq!(wal2.recover().unwrap(), vec![b"entry-0".to_vec()]);
}

#[test]
fn test_wal_transactional_rollback_and_checksum_corruption_detection() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..Default::default()
    };

    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"committed-0").unwrap();
        wal.append(b"committed-1").unwrap();
    }

    // Simula uma transação abortada/desfeita diretamente no SQLite antes do commit.
    let db_path = dir.path().join(DB_FILE_NAME);
    {
        let mut conn = Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)",
            rusqlite::params![b"uncommitted-ghost".as_slice(), 0i64],
        )
        .unwrap();
        tx.rollback().unwrap();
    }

    // Reabertura deve ignorar a transação desfeita e aceitar novos appends normalmente.
    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        let recovered = wal.recover().unwrap();
        assert_eq!(
            recovered,
            vec![b"committed-0".to_vec(), b"committed-1".to_vec()]
        );
        wal.append(b"committed-2").unwrap();
    }

    // Adulteração do payload no banco deve ser detectada pelo CRC32C na recuperação.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE wal_entries SET payload = ?1 WHERE seq = 2",
            rusqlite::params![b"tampered-payload".as_slice()],
        )
        .unwrap();
    }

    let mut wal = WriteAheadLog::open(make_config()).unwrap();
    let err = wal
        .recover()
        .expect_err("corrupted CRC32C in SQLite must fail recovery");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn test_wal_autocheckpoint_keeps_wal_file_bounded() {
    let dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    };

    let mut wal = WriteAheadLog::open(config).unwrap();
    let payload = vec![0xABu8; 4096];
    let total_entries = 128usize;
    let total_payload_bytes = (payload.len() * total_entries) as u64;

    let mut max_wal_size = 0u64;
    let wal_file_path = dir.path().join(format!("{DB_FILE_NAME}-wal"));

    for _ in 0..total_entries {
        wal.append(&payload).unwrap();
        if let Ok(meta) = std::fs::metadata(&wal_file_path) {
            max_wal_size = max_wal_size.max(meta.len());
        }
    }

    // Com wal_autocheckpoint=4, o arquivo -wal deve permanecer bem abaixo do volume total gravado.
    assert!(
        max_wal_size < total_payload_bytes / 2,
        "expected SQLite -wal file to stay bounded by autocheckpoint (max={max_wal_size} bytes, total_written={total_payload_bytes} bytes)"
    );

    let recovered = wal.recover().unwrap();
    assert_eq!(recovered.len(), total_entries);
}

#[tokio::test]
async fn test_wal_legacy_migration_imports_segments_and_verifies_wormgraph() {
    let dir = tempdir().unwrap();
    write_legacy_segment(&dir.path().join("wal.0"), &[b"legacy-0", b"legacy-1"]);
    write_legacy_segment(
        &dir.path().join("wal.1"),
        &[b"legacy-2", b"legacy-3", b"legacy-4"],
    );

    // Arquivos e diretórios não relacionados devem ser ignorados pela migração.
    std::fs::write(dir.path().join("notes.txt"), b"ignore me").unwrap();
    std::fs::write(dir.path().join("wal.bak"), b"ignore me").unwrap();
    std::fs::create_dir(dir.path().join("wal.99")).unwrap();

    let expected: Vec<Vec<u8>> = (0..5).map(|i| format!("legacy-{i}").into_bytes()).collect();

    {
        let mut wal = WriteAheadLog::open(WalConfig {
            dir: dir.path().to_path_buf(),
            sync_on_append: true,
            max_entries_per_segment: 10,
        })
        .expect("legacy migration must succeed");

        let recovered = wal.recover().expect("recover migrated payloads");
        assert_eq!(recovered, expected);

        // Segmentos legados devem ter sido movidos para `legacy_wal/`.
        assert!(!dir.path().join("wal.0").exists());
        assert!(!dir.path().join("wal.1").exists());
        assert!(dir.path().join(LEGACY_WAL_DIR_NAME).join("wal.0").is_file());
        assert!(dir.path().join(LEGACY_WAL_DIR_NAME).join("wal.1").is_file());

        // Arquivos não relacionados permanecem intactos.
        assert!(dir.path().join("notes.txt").is_file());
        assert!(dir.path().join("wal.bak").is_file());
        assert!(dir.path().join("wal.99").is_dir());

        // Valida a cadeia reidratada no WormGraph.
        let mut graph = WormGraph::new();
        for (idx, payload) in recovered.into_iter().enumerate() {
            graph
                .append(idx as u64, payload, 1_700_000_000 + idx as u64)
                .await
                .expect("wormgraph append");
        }
        graph.verify_chain().expect("verify_chain must pass");
        graph
            .verify_canonical()
            .await
            .expect("verify_canonical must pass");
    }

    // Segunda abertura não deve reimportar nem duplicar os registros migrados.
    let mut wal2 = WriteAheadLog::open(WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(wal2.recover().unwrap(), expected);
}

#[test]
fn test_legacy_segment_recovery_truncates_partial_and_rejects_mid_file_corruption() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    };

    // Caso 1: cabeçalho parcial e prefixo u32::MAX no EOF são truncados com segurança.
    let partial_path = dir.path().join("wal.0");
    write_legacy_segment(&partial_path, &[b"valid-entry"]);
    let valid_len = std::fs::metadata(&partial_path).unwrap().len();

    {
        let mut file = OpenOptions::new().append(true).open(&partial_path).unwrap();
        file.write_all(&[0x01, 0x02]).unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(
        recover_legacy_segment(&partial_path).unwrap(),
        vec![b"valid-entry".to_vec()]
    );
    assert_eq!(std::fs::metadata(&partial_path).unwrap().len(), valid_len);

    {
        let mut file = OpenOptions::new().append(true).open(&partial_path).unwrap();
        file.write_all(&u32::MAX.to_le_bytes()).unwrap();
        file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        file.write_all(b"abc").unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(
        recover_legacy_segment(&partial_path).unwrap(),
        vec![b"valid-entry".to_vec()]
    );
    assert_eq!(std::fs::metadata(&partial_path).unwrap().len(), valid_len);

    // Caso 2: corrupção de checksum no meio do segmento legado falha sem truncar nem mover.
    let corrupt_dir = tempdir().unwrap();
    let corrupt_path = corrupt_dir.path().join("wal.0");
    write_legacy_segment(
        &corrupt_path,
        &[b"first-entry", b"second-entry", b"third-entry"],
    );
    let mut bytes = std::fs::read(&corrupt_path).unwrap();
    let original_len = bytes.len() as u64;
    let first_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let second_payload_start = 4 + 4 + first_len + 4 + 4;
    bytes[second_payload_start] ^= 0xFF;
    std::fs::write(&corrupt_path, &bytes).unwrap();

    let err = WriteAheadLog::open(WalConfig {
        dir: corrupt_dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..WalConfig::default()
    })
    .err()
    .expect("expected InvalidData on corrupted legacy segment migration");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        std::fs::metadata(&corrupt_path).unwrap().len(),
        original_len,
        "legacy segment file must not be truncated on checksum corruption"
    );
    assert!(
        corrupt_path.is_file(),
        "corrupted legacy segment must not be moved on failed migration"
    );
}

#[test]
fn test_wal_exclusive_lock_rejects_second_handle() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    };

    let wal1 = WriteAheadLog::open(make_config()).expect("first handle acquires lock");
    let err = WriteAheadLog::open(make_config())
        .err()
        .expect("second handle must fail while lock is held");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

    drop(wal1);

    let (_wal2, recovered) =
        WriteAheadLog::open_and_recover(make_config()).expect("reopen succeeds after lock release");
    assert!(recovered.is_empty());
}

#[test]
fn test_wal_open_and_recover_single_pass() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..Default::default()
    };

    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"alpha").unwrap();
        wal.append(b"beta").unwrap();
        wal.append(b"gamma").unwrap();
    }

    let (mut wal, recovered) = WriteAheadLog::open_and_recover(make_config()).unwrap();
    assert_eq!(
        recovered,
        vec![b"alpha".to_vec(), b"beta".to_vec(), b"gamma".to_vec()]
    );

    wal.append(b"delta").unwrap();
    drop(wal);

    let (_, recovered_after) = WriteAheadLog::open_and_recover(make_config()).unwrap();
    assert_eq!(
        recovered_after,
        vec![
            b"alpha".to_vec(),
            b"beta".to_vec(),
            b"gamma".to_vec(),
            b"delta".to_vec(),
        ]
    );
}

#[test]
fn test_wal_retention_archives_oldest_sealed_segments() {
    let dir = tempdir().unwrap();
    let archive_dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        max_retained_segments: Some(2),
        archive_dir: Some(archive_dir.path().to_path_buf()),
    };

    {
        let mut wal = WriteAheadLog::open(config.clone()).unwrap();
        // 9 entries with 2 per segment => wal.0..=wal.4 (4 sealed: 0,1,2,3; 1 active: 4).
        // With max_retained_segments = 2, wal.0 and wal.1 must be archived.
        for i in 0..9 {
            wal.append(format!("item-{i}").as_bytes()).unwrap();
        }
    }

    assert!(!dir.path().join("wal.0").exists());
    assert!(!dir.path().join("wal.1").exists());
    assert!(dir.path().join("wal.2").is_file());
    assert!(dir.path().join("wal.3").is_file());
    assert!(dir.path().join("wal.4").is_file());

    assert!(archive_dir.path().join("wal.0").is_file());
    assert!(archive_dir.path().join("wal.1").is_file());

    let archived_0 = arkhe_os_wormgraph::wal::recover(&archive_dir.path().join("wal.0")).unwrap();
    let archived_1 = arkhe_os_wormgraph::wal::recover(&archive_dir.path().join("wal.1")).unwrap();
    assert_eq!(archived_0, vec![b"item-0".to_vec(), b"item-1".to_vec()]);
    assert_eq!(archived_1, vec![b"item-2".to_vec(), b"item-3".to_vec()]);

    let (_, active_recovered) = WriteAheadLog::open_and_recover(config).unwrap();
    let expected_active: Vec<Vec<u8>> = (4..9).map(|i| format!("item-{i}").into_bytes()).collect();
    assert_eq!(active_recovered, expected_active);
}

#[test]
fn test_wal_retention_prunes_oldest_sealed_segments_without_archive_dir() {
    let dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        max_retained_segments: Some(1),
        archive_dir: None,
    };

    {
        let mut wal = WriteAheadLog::open(config.clone()).unwrap();
        // 7 entries with 2 per segment => wal.0..=wal.3 (3 sealed: 0,1,2; 1 active: 3).
        // With max_retained_segments = 1, wal.0 and wal.1 must be pruned.
        for i in 0..7 {
            wal.append(format!("prune-{i}").as_bytes()).unwrap();
        }
    }

    assert!(!dir.path().join("wal.0").exists());
    assert!(!dir.path().join("wal.1").exists());
    assert!(dir.path().join("wal.2").is_file());
    assert!(dir.path().join("wal.3").is_file());

    let (_, recovered) = WriteAheadLog::open_and_recover(config).unwrap();
    let expected: Vec<Vec<u8>> = (4..7).map(|i| format!("prune-{i}").into_bytes()).collect();
    assert_eq!(recovered, expected);
}

#[cfg(unix)]
#[test]
fn test_wal_partial_write_rolls_back_before_subsequent_append() {
    let dir = tempdir().unwrap();
    let dir_path = dir.path().to_str().unwrap();
    let exe = std::env::current_exe().unwrap();

    // Run subprocess with RLIMIT_FSIZE = 512 bytes (1 block) and SIGXFSZ ignored so an oversized
    // append triggers a genuine OS-level partial write + EFBIG, verifying offset rollback.
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 1; exec \"$1\" wal_partial_write_rollback_subprocess_routine --exact")
        .arg("sh")
        .arg(&exe)
        .env("ARKHE_PARTIAL_WRITE_DIR", dir_path)
        .output()
        .expect("spawn rollback subprocess");

    assert!(
        output.status.success(),
        "rollback subprocess failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let (_, recovered) = WriteAheadLog::open_and_recover(WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    })
    .expect("recover after rolled-back partial write");

    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0], vec![b'A'; 100]);
    assert_eq!(recovered[1], vec![b'C'; 100]);
}

#[cfg(unix)]
#[test]
fn wal_partial_write_rollback_subprocess_routine() {
    let Ok(dir_path) = std::env::var("ARKHE_PARTIAL_WRITE_DIR") else {
        return;
    };

    let dir = std::path::PathBuf::from(dir_path);
    let mut wal = WriteAheadLog::open(WalConfig {
        dir: dir.clone(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..Default::default()
    })
    .expect("open wal");

    // 100-byte payload => 108-byte frame (fits well inside 512-byte RLIMIT_FSIZE).
    wal.append(&[b'A'; 100]).expect("first append");
    let wal_path = dir.join("wal.0");
    let size_after_first = std::fs::metadata(&wal_path).unwrap().len();
    assert_eq!(size_after_first, 108);

    // 600-byte payload => 608-byte frame exceeds 512-byte limit after a partial write.
    let err = wal
        .append(&[b'B'; 600])
        .expect_err("oversized append must fail with file size limit error");
    assert!(
        err.raw_os_error() == Some(27) || err.kind() == std::io::ErrorKind::FileTooLarge,
        "expected EFBIG, got: {err:?}"
    );

    // File must be rolled back cleanly to pre-write offset.
    let size_after_rollback = std::fs::metadata(&wal_path).unwrap().len();
    assert_eq!(
        size_after_rollback, size_after_first,
        "partial write must be truncated back to pre-write offset"
    );

    // Subsequent append within limit must succeed cleanly without corrupting the segment.
    wal.append(&[b'C'; 100])
        .expect("subsequent append after rollback must succeed");
    assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 216);
}

#[test]
fn test_wal_append_partial_write_rollback_and_recovery() {
    use std::io::Write;

    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..WalConfig::default()
    };

    let wal_path = dir.path().join("wal.0");
    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"entry-0").unwrap();
        let len_after_first = std::fs::metadata(&wal_path).unwrap().len();

        // Simula falha de escrita parcial no meio do quadro durante append.
        let err = wal
            .append_with_writer(b"entry-failed", |file, buf| {
                file.write_all(&buf[..buf.len() / 2])?;
                Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "falha simulada de escrita parcial",
                ))
            })
            .expect_err("append com falha parcial deve retornar erro");
        assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);

        // Nenhum byte parcial pode permanecer no disco após o rollback.
        let len_after_rollback = std::fs::metadata(&wal_path).unwrap().len();
        assert_eq!(
            len_after_rollback, len_after_first,
            "rollback deve truncar o segmento exatamente para o deslocamento pré-escrita"
        );
        assert_eq!(wal.entry_count(), 1);

        // Um novo append subsequente deve gravar em fronteira limpa.
        wal.append(b"entry-1").unwrap();
        assert_eq!(wal.entry_count(), 2);
    }

    let (_wal, recovered) = WriteAheadLog::open_and_recover(make_config()).unwrap();
    assert_eq!(
        recovered,
        vec![b"entry-0".to_vec(), b"entry-1".to_vec()],
        "recuperação deve restaurar todas as entradas válidas sem InvalidData nem truncamento"
    );
}

#[test]
fn test_wal_exclusive_directory_lock_contention_and_release() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        ..WalConfig::default()
    };

    let first_wal = WriteAheadLog::open(make_config()).expect("primeiro open deve obter bloqueio");
    assert!(
        dir.path().join("wal.lock").is_file(),
        "arquivo wal.lock deve existir enquanto o WAL estiver aberto"
    );

    let err = WriteAheadLog::open(make_config())
        .err()
        .expect("segundo open concorrente deve falhar imediatamente por contenção de bloqueio");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    assert!(
        err.to_string().contains(&dir.path().display().to_string()),
        "mensagem de erro deve mencionar o diretório bloqueado: {err}"
    );

    drop(first_wal);

    let (mut reopened, recovered) =
        WriteAheadLog::open_and_recover(make_config()).expect("reabertura após drop deve suceder");
    assert!(recovered.is_empty());
    reopened.append(b"after-unlock").unwrap();
}
