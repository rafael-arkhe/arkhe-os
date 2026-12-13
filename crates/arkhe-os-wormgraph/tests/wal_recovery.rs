use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog};
use tempfile::tempdir;

#[test]
fn test_wal_recovery_truncates_partial_or_corrupt_entry() {
    let dir = tempdir().expect("tempdir creation");
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..WalConfig::default()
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
        ..WalConfig::default()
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
        ..WalConfig::default()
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
fn test_wal_monotonic_segments_across_multiple_rotations() {
    let dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..WalConfig::default()
    };

    let mut wal = WriteAheadLog::open(config).unwrap();
    for i in 0..7 {
        wal.append(format!("entry-{i}").as_bytes()).unwrap();
    }
    drop(wal);

    for idx in 0..=3 {
        assert!(
            dir.path().join(format!("wal.{idx}")).is_file(),
            "expected wal.{idx} to exist"
        );
    }

    // Create unrelated non-segment files that must be ignored during scanning.
    std::fs::write(dir.path().join("notes.txt"), b"ignore me").unwrap();
    std::fs::write(dir.path().join("wal.bak"), b"ignore me").unwrap();
    std::fs::create_dir(dir.path().join("wal.99")).unwrap();

    let mut wal2 = WriteAheadLog::open(WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..WalConfig::default()
    })
    .unwrap();
    let recovered = wal2.recover().unwrap();

    let expected: Vec<Vec<u8>> = (0..7).map(|i| format!("entry-{i}").into_bytes()).collect();
    assert_eq!(recovered, expected);
}

#[test]
fn test_wal_reopen_restores_active_segment_and_appends() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..WalConfig::default()
    };

    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"e0").unwrap();
        wal.append(b"e1").unwrap();
        wal.append(b"e2").unwrap();
    }

    // Reopen when wal.1 has 1/2 entries; next append fills wal.1 and the one after rotates to wal.2.
    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"e3").unwrap();
        assert!(!dir.path().join("wal.2").exists());
        wal.append(b"e4").unwrap();
        assert!(dir.path().join("wal.2").is_file());
    }

    // Reopen when wal.2 has 1/2 entries, fill it, then reopen when full and append to verify rotation to wal.3.
    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"e5").unwrap();
        assert!(!dir.path().join("wal.3").exists());
    }
    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"e6").unwrap();
        assert!(dir.path().join("wal.3").is_file());
    }

    let mut wal = WriteAheadLog::open(make_config()).unwrap();
    let recovered = wal.recover().unwrap();
    let expected: Vec<Vec<u8>> = (0..7).map(|i| format!("e{i}").into_bytes()).collect();
    assert_eq!(recovered, expected);
}

#[test]
fn test_wal_mid_file_checksum_corruption_fails_without_truncating() {
    let dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..WalConfig::default()
    };

    {
        let mut wal = WriteAheadLog::open(config).unwrap();
        wal.append(b"first-entry").unwrap();
        wal.append(b"second-entry").unwrap();
        wal.append(b"third-entry").unwrap();
    }

    let wal_path = dir.path().join("wal.0");
    let mut bytes = std::fs::read(&wal_path).unwrap();
    let original_len = bytes.len() as u64;

    // Entry layout: [len: 4][crc: 4][payload: len]
    let first_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let second_payload_start = 4 + 4 + first_len + 4 + 4;
    bytes[second_payload_start] ^= 0xFF;
    std::fs::write(&wal_path, &bytes).unwrap();

    let err = WriteAheadLog::open(WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..WalConfig::default()
    })
    .err()
    .expect("expected InvalidData error on mid-file checksum corruption");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    let after_len = std::fs::metadata(&wal_path).unwrap().len();
    assert_eq!(
        after_len, original_len,
        "segment file must not be truncated on checksum corruption"
    );
}

#[test]
fn test_wal_partial_header_and_huge_length_prefix_truncate_safely() {
    use std::io::Write;

    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
        ..WalConfig::default()
    };

    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        wal.append(b"valid-entry").unwrap();
    }

    let wal_path = dir.path().join("wal.0");
    let valid_len = std::fs::metadata(&wal_path).unwrap().len();

    // Case 1: partial 2-byte length header at EOF
    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .unwrap();
        file.write_all(&[0x01, 0x02]).unwrap();
        file.sync_all().unwrap();
    }
    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        let recovered = wal.recover().unwrap();
        assert_eq!(recovered, vec![b"valid-entry".to_vec()]);
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), valid_len);
    }

    // Case 2: corrupt u32::MAX length prefix at EOF must not OOM and must truncate cleanly
    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .unwrap();
        file.write_all(&u32::MAX.to_le_bytes()).unwrap();
        file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        file.write_all(b"abc").unwrap();
        file.sync_all().unwrap();
    }
    {
        let mut wal = WriteAheadLog::open(make_config()).unwrap();
        let recovered = wal.recover().unwrap();
        assert_eq!(recovered, vec![b"valid-entry".to_vec()]);
        assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), valid_len);
    }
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
