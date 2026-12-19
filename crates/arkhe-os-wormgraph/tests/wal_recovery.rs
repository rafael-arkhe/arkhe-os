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

fn write_legacy_segment(path: &Path, payloads: &[&[u8]]) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .expect("create legacy segment");
    for payload in payloads {
        let entry = WalEntry::new(payload.to_vec());
        entry.serialize(&mut file).expect("serialize legacy entry");
    }
    file.sync_all().expect("sync legacy segment");
}

#[test]
fn test_wal_append_and_recover() {
    let dir = tempdir().unwrap();
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
    };

    {
        let mut wal = WriteAheadLog::open(config).unwrap();
        wal.append(b"payload1").unwrap();
        wal.append(b"payload2").unwrap();
        wal.append(b"payload3").unwrap();
    }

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
fn test_wal_open_and_recover_single_pass() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 2,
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
fn test_wal_exclusive_locking_rejects_second_writer() {
    let dir = tempdir().unwrap();
    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
    };

    let mut wal1 = WriteAheadLog::open(make_config()).expect("first WAL open must succeed");
    wal1.append(b"entry-0").expect("first writer append");

    // A segunda abertura no mesmo diretório deve falhar imediatamente por bloqueio exclusivo.
    let err = WriteAheadLog::open(make_config())
        .err()
        .expect("second WAL open must fail while first handle is active");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::WouldBlock,
        "expected WouldBlock on exclusive lock contention, got: {err}"
    );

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
        max_entries_per_segment: 10,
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
        // Mapeado para PRAGMA wal_autocheckpoint = 4 páginas (~16 KiB).
        max_entries_per_segment: 4,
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
    })
    .unwrap();
    assert_eq!(wal2.recover().unwrap(), expected);
}

async fn rehydrate_chain_hashes(payloads: &[Vec<u8>]) -> Vec<[u8; 32]> {
    let mut graph = WormGraph::new();
    let mut hashes = Vec::with_capacity(payloads.len());
    for (idx, payload) in payloads.iter().enumerate() {
        let hash = graph
            .append(idx as u64, payload.clone(), 1_700_000_000 + idx as u64)
            .await
            .expect("wormgraph append");
        hashes.push(hash.0);
    }
    graph.verify_chain().expect("verify_chain must pass");
    graph
        .verify_canonical()
        .await
        .expect("verify_canonical must pass");
    hashes
}

#[tokio::test]
async fn test_wal_legacy_migration_crash_before_rename_is_idempotent() {
    let dir = tempdir().unwrap();
    write_legacy_segment(&dir.path().join("wal.0"), &[b"legacy-0", b"legacy-1"]);
    write_legacy_segment(
        &dir.path().join("wal.1"),
        &[b"legacy-2", b"legacy-3", b"legacy-4"],
    );

    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
    };

    let expected: Vec<Vec<u8>> = (0..5).map(|i| format!("legacy-{i}").into_bytes()).collect();
    let initial_chain_hashes = {
        let mut wal = WriteAheadLog::open(make_config()).expect("primeira migração deve suceder");
        let recovered = wal.recover().expect("recuperação inicial após migração");
        assert_eq!(recovered, expected);
        rehydrate_chain_hashes(&recovered).await
    };

    // Simula crash entre tx.commit() e std::fs::rename(): restaura wal.0 e wal.1 na raiz.
    let backup_dir = dir.path().join(LEGACY_WAL_DIR_NAME);
    std::fs::copy(backup_dir.join("wal.0"), dir.path().join("wal.0")).unwrap();
    std::fs::copy(backup_dir.join("wal.1"), dir.path().join("wal.1")).unwrap();

    let mut wal_reopened =
        WriteAheadLog::open(make_config()).expect("reabertura após crash antes do rename");
    let recovered_after_crash = wal_reopened.recover().expect("recuperação após reabertura");
    assert_eq!(
        recovered_after_crash, expected,
        "segmentos já comprometidos não podem ser duplicados após crash antes do rename"
    );

    let chain_hashes_after_crash = rehydrate_chain_hashes(&recovered_after_crash).await;
    assert_eq!(
        chain_hashes_after_crash, initial_chain_hashes,
        "hashes da cadeia WormGraph devem permanecer idênticos após reinicialização"
    );

    assert!(!dir.path().join("wal.0").exists());
    assert!(!dir.path().join("wal.1").exists());
    assert!(backup_dir.join("wal.0").is_file());
    assert!(backup_dir.join("wal.1").is_file());
}

#[tokio::test]
async fn test_wal_legacy_migration_partial_rename_crash_completes_cleanup() {
    let dir = tempdir().unwrap();
    write_legacy_segment(&dir.path().join("wal.0"), &[b"legacy-0", b"legacy-1"]);
    write_legacy_segment(
        &dir.path().join("wal.1"),
        &[b"legacy-2", b"legacy-3", b"legacy-4"],
    );

    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
    };

    let expected: Vec<Vec<u8>> = (0..5).map(|i| format!("legacy-{i}").into_bytes()).collect();
    let initial_chain_hashes = {
        let mut wal = WriteAheadLog::open(make_config()).expect("primeira migração deve suceder");
        let recovered = wal.recover().expect("recuperação inicial");
        assert_eq!(recovered, expected);
        rehydrate_chain_hashes(&recovered).await
    };

    // Simula crash após mover wal.0 e antes de mover wal.1 para legacy_wal/.
    let backup_dir = dir.path().join(LEGACY_WAL_DIR_NAME);
    std::fs::rename(backup_dir.join("wal.1"), dir.path().join("wal.1")).unwrap();
    assert!(!dir.path().join("wal.0").exists());
    assert!(dir.path().join("wal.1").is_file());
    assert!(backup_dir.join("wal.0").is_file());
    assert!(!backup_dir.join("wal.1").exists());

    let mut wal_reopened =
        WriteAheadLog::open(make_config()).expect("reabertura após rename parcial");
    let recovered_after_crash = wal_reopened
        .recover()
        .expect("recuperação após rename parcial");
    assert_eq!(recovered_after_crash, expected);
    assert_eq!(
        rehydrate_chain_hashes(&recovered_after_crash).await,
        initial_chain_hashes
    );

    assert!(!dir.path().join("wal.0").exists());
    assert!(!dir.path().join("wal.1").exists());
    assert!(backup_dir.join("wal.0").is_file());
    assert!(backup_dir.join("wal.1").is_file());
}

#[test]
fn test_wal_legacy_migration_rejects_mismatched_segment_hash() {
    let dir = tempdir().unwrap();
    write_legacy_segment(&dir.path().join("wal.0"), &[b"legacy-0", b"legacy-1"]);
    write_legacy_segment(&dir.path().join("wal.1"), &[b"legacy-2", b"legacy-3"]);

    let make_config = || WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
    };

    let expected: Vec<Vec<u8>> = (0..4).map(|i| format!("legacy-{i}").into_bytes()).collect();
    {
        let mut wal = WriteAheadLog::open(make_config()).expect("primeira migração deve suceder");
        assert_eq!(wal.recover().unwrap(), expected);
    }

    // Reintroduz wal.1 com conteúdo adulterado após o segmento já ter sido migrado.
    let tampered_path = dir.path().join("wal.1");
    write_legacy_segment(&tampered_path, &[b"legacy-2", b"adulterado"]);

    let err = WriteAheadLog::open(make_config())
        .err()
        .expect("hash divergente em segmento já migrado deve falhar fechado");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        tampered_path.is_file(),
        "segmento adulterado não deve ser movido para legacy_wal/ quando a migração falha"
    );

    // Removendo o arquivo adulterado, o banco permanece intacto sem duplicações.
    std::fs::remove_file(&tampered_path).unwrap();
    let mut wal_after = WriteAheadLog::open(make_config()).unwrap();
    assert_eq!(wal_after.recover().unwrap(), expected);
}

#[test]
fn test_legacy_segment_recovery_truncates_partial_and_rejects_mid_file_corruption() {
    let dir = tempdir().unwrap();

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

#[tokio::test]
async fn wormgraph_recovery_5k_wal_records_single_tx_budget() {
    use std::time::{Duration, Instant};

    const RECORD_COUNT: usize = 5_000;

    let dir = tempdir().unwrap();
    let wal_config = WalConfig {
        dir: dir.path().to_path_buf(),
        ..WalConfig::default()
    };

    // Inicializa o banco SQLite do WAL e semeia 5.000 registros válidos em uma transação,
    // limpando o índice `events` em seguida para forçar a reindexação completa na recuperação.
    let db_path = {
        let wal = WriteAheadLog::open(wal_config.clone()).unwrap();
        wal.db_path().to_path_buf()
    };
    {
        let mut conn = Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        {
            let mut stmt = tx
                .prepare("INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)")
                .unwrap();
            for i in 0..RECORD_COUNT {
                let payload = format!("wormgraph-wal-record-{i:05}").into_bytes();
                let checksum = i64::from(WalEntry::compute_checksum(&payload));
                stmt.execute(rusqlite::params![payload.as_slice(), checksum])
                    .unwrap();
            }
        }
        tx.execute("DELETE FROM events", []).unwrap();
        tx.commit().unwrap();
    }

    let start = Instant::now();
    let (wal, graph) = arkhe_os_wormgraph::recover_from_wal(wal_config)
        .await
        .expect("recuperação de 5.000 registros WAL deve suceder");
    let elapsed = start.elapsed();

    let index = wal.index();
    assert_eq!(
        graph.len(),
        RECORD_COUNT,
        "todos os {RECORD_COUNT} registros devem ser reidratados no WormGraph"
    );
    assert_eq!(
        index.count().unwrap(),
        RECORD_COUNT,
        "todos os {RECORD_COUNT} registros devem estar indexados no SqliteIndex"
    );
    assert!(
        index.query_by_sequence(0).is_some(),
        "primeiro registro (seq=0) deve estar indexado"
    );
    assert!(
        index.query_by_sequence((RECORD_COUNT / 2) as i64).is_some(),
        "registro intermediário deve estar indexado"
    );
    assert!(
        index.query_by_sequence((RECORD_COUNT - 1) as i64).is_some(),
        "último registro deve estar indexado"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "recuperação de {RECORD_COUNT} registros WAL excedeu orçamento de 500ms: {elapsed:?}"
    );
    assert!(
        graph.verify_chain_call_count() <= 1,
        "verify_chain deve ser executado no máximo uma vez, mas foi chamado {} vezes",
        graph.verify_chain_call_count()
    );
    assert_eq!(
        graph.verify_chain_call_count(),
        1,
        "verify_chain deve ser executado exatamente uma vez via verify_canonical"
    );
}
