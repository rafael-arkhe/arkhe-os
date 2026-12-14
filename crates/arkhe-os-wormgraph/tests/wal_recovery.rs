use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog};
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
fn test_wal_monotonic_segments_across_multiple_rotations() {
    let dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        ..Default::default()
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
        ..Default::default()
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
        ..Default::default()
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
        ..Default::default()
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
        ..Default::default()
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
        ..Default::default()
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
