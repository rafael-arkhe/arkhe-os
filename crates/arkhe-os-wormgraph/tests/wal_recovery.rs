use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use arkhe_os_wormgraph::wal::{
    recover as recover_legacy_segment, RecoveryAuditEvent, WalConfig, WalEntry, WriteAheadLog,
    DB_FILE_NAME, LEGACY_WAL_DIR_NAME,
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
    let outcome1 = recover_legacy_segment(&partial_path).unwrap();
    assert_eq!(outcome1.payloads, vec![b"valid-entry".to_vec()]);
    assert!(outcome1.report.audit_events.iter().any(|ev| matches!(
        ev,
        RecoveryAuditEvent::WalTailTruncated {
            valid_offset,
            discarded_bytes: 2,
            ..
        } if *valid_offset == valid_len
    )));
    assert_eq!(std::fs::metadata(&partial_path).unwrap().len(), valid_len);

    {
        let mut file = OpenOptions::new().append(true).open(&partial_path).unwrap();
        file.write_all(&u32::MAX.to_le_bytes()).unwrap();
        file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        file.write_all(b"abc").unwrap();
        file.sync_all().unwrap();
    }
    let outcome2 = recover_legacy_segment(&partial_path).unwrap();
    assert_eq!(outcome2.payloads, vec![b"valid-entry".to_vec()]);
    assert!(outcome2.report.audit_events.iter().any(|ev| matches!(
        ev,
        RecoveryAuditEvent::WalTailTruncated {
            valid_offset,
            discarded_bytes: 11,
            ..
        } if *valid_offset == valid_len
    )));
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

#[cfg(unix)]
#[test]
fn wormgraph_daemon_recovery_5k_wal_records_tx_frame_budget() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    use arkhe_os_wormgraph::cid::compute_cid_v1;
    use arkhe_os_wormgraph::index::sqlite::SqliteIndex;

    const RECORD_COUNT: usize = 5_000;
    const EXPECTED_MAX_TX_BUDGET: usize = 10;

    /// Lê o cabeçalho e os quadros válidos do arquivo SQLite `-wal`, retornando
    /// `(checkpoint_seq, committed_txs)` para a geração ativa do WAL.
    fn inspect_sqlite_wal_commits(wal_path: &Path) -> (u32, usize) {
        let wal = std::fs::read(wal_path).expect("falha ao ler arquivo SQLite -wal");
        assert!(
            wal.len() >= 32,
            "arquivo SQLite -wal inválido: tamanho {} bytes",
            wal.len()
        );
        let page_size = u32::from_be_bytes(wal[8..12].try_into().unwrap()) as usize;
        let checkpoint_seq = u32::from_be_bytes(wal[12..16].try_into().unwrap());
        let salt1 = u32::from_be_bytes(wal[16..20].try_into().unwrap());
        let salt2 = u32::from_be_bytes(wal[20..24].try_into().unwrap());
        assert!(page_size >= 512, "page_size SQLite inválido: {page_size}");

        let frame_size = 24 + page_size;
        let mut committed_txs = 0usize;
        let mut offset = 32usize;
        while offset + frame_size <= wal.len() {
            let db_size = u32::from_be_bytes(wal[offset + 4..offset + 8].try_into().unwrap());
            let frame_salt1 = u32::from_be_bytes(wal[offset + 8..offset + 12].try_into().unwrap());
            let frame_salt2 = u32::from_be_bytes(wal[offset + 12..offset + 16].try_into().unwrap());
            if frame_salt1 != salt1 || frame_salt2 != salt2 {
                break;
            }
            if db_size > 0 {
                committed_txs += 1;
            }
            offset += frame_size;
        }
        (checkpoint_seq, committed_txs)
    }

    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("wormgraph");
    let db_path = data_dir.join(DB_FILE_NAME);
    let wal_file_path = data_dir.join(format!("{DB_FILE_NAME}-wal"));

    // Inicializa o esquema canônico do WAL e índice via WriteAheadLog::open.
    {
        let _wal = WriteAheadLog::open(WalConfig {
            dir: data_dir.clone(),
            ..WalConfig::default()
        })
        .expect("falha ao inicializar WAL");
    }

    // Semeia 5.000 entradas válidas em uma única transação para preparar o teste rapidamente.
    {
        let mut conn = Connection::open(&db_path).expect("falha ao abrir wormgraph.db");
        let tx = conn
            .transaction()
            .expect("falha ao iniciar transação de semente");
        {
            let mut stmt = tx
                .prepare("INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)")
                .expect("falha ao preparar INSERT em wal_entries");
            for i in 0..RECORD_COUNT {
                let payload = format!("wal-record-{i:05}").into_bytes();
                let checksum = i64::from(WalEntry::compute_checksum(&payload));
                stmt.execute(rusqlite::params![payload, checksum])
                    .expect("falha ao semear entrada WAL");
            }
        }
        tx.commit().expect("falha ao confirmar semente WAL");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("falha ao executar checkpoint da semente WAL");
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .env("ARKHE_WORMGRAPH_HEALTH_ADDR", "127.0.0.1:0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-wormgraph");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut child_guard = ChildGuard(Some(child));
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;

    for _ in 0..50 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            ready = true;
            break;
        }
    }
    assert!(
        ready,
        "arkhe-wormgraph não concluiu a recuperação de {RECORD_COUNT} registros WAL"
    );

    // Inspeciona o arquivo -wal enquanto o daemon está ativo (antes do checkpoint de encerramento).
    let (checkpoint_seq, committed_txs) = inspect_sqlite_wal_commits(&wal_file_path);
    assert_eq!(
        checkpoint_seq, 0,
        "recuperação em lotes de {RECORD_COUNT} registros não deve disparar resets de autocheckpoint \
         (checkpoint_seq={checkpoint_seq}, committed_txs={committed_txs})"
    );
    assert!(
        (1..=EXPECTED_MAX_TX_BUDGET).contains(&committed_txs),
        "recuperação de {RECORD_COUNT} registros WAL excedeu orçamento transacional: \
         {committed_txs} transações SQLite (esperado entre 1 e {EXPECTED_MAX_TX_BUDGET}; \
         autocommit por registro produziria >= {RECORD_COUNT})"
    );

    let mut running = child_guard.0.take().expect("processo filho ausente");
    let kill_status = Command::new("kill")
        .args(["-TERM", &running.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let exit_status = running
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-wormgraph");
    assert!(
        exit_status.success(),
        "arkhe-wormgraph não encerrou com código 0 após SIGTERM: {exit_status:?}"
    );

    // Confirma que todos os 5.000 registros foram indexados com CID e payload_hash íntegros.
    let index = SqliteIndex::open(&db_path).expect("falha ao reabrir SqliteIndex");
    assert_eq!(index.count().unwrap(), RECORD_COUNT);

    let first_payload = format!("wal-record-{:05}", 0).into_bytes();
    let first = index
        .query_by_sequence(0)
        .expect("registro inicial ausente no índice");
    assert_eq!(first.cid, compute_cid_v1(&first_payload));
    assert_eq!(
        first.payload_hash,
        blake3::hash(&first_payload).as_bytes().to_vec()
    );

    let last_idx = RECORD_COUNT - 1;
    let last_payload = format!("wal-record-{last_idx:05}").into_bytes();
    let last = index
        .query_by_sequence(last_idx as i64)
        .expect("registro final ausente no índice");
    assert_eq!(last.cid, compute_cid_v1(&last_payload));
    assert_eq!(
        last.payload_hash,
        blake3::hash(&last_payload).as_bytes().to_vec()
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

#[test]
fn test_wal_crc32c_iscsi_canonical_vector_and_parity() {
    /// Referência canônica bit-a-bit CRC32C (Castagnoli / iSCSI, polinômio refletido 0x82F63B78).
    fn crc32c_reference_bitwise(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
        !crc
    }

    // Vetor canônico iSCSI/Castagnoli (RFC 3720 / ITU-T).
    assert_eq!(
        WalEntry::compute_checksum(b"123456789"),
        0xE306_9283,
        "CRC32C do vetor canônico iSCSI \"123456789\" deve ser 0xE3069283"
    );
    assert_eq!(
        WalEntry::compute_checksum(b""),
        0x0000_0000,
        "CRC32C de payload vazio deve ser 0x00000000"
    );

    // Paridade bit-a-bit em todos os comprimentos de 0..=64 bytes (cobrindo restos mod 4) e 512 bytes.
    for len in (0usize..=64).chain([127, 128, 255, 512, 1025]) {
        let payload: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
            .collect();
        let expected = crc32c_reference_bitwise(&payload);
        let actual = WalEntry::compute_checksum(&payload);
        assert_eq!(
            actual, expected,
            "divergência de paridade CRC32C para payload de {len} bytes"
        );

        let entry = WalEntry::new(payload);
        assert_eq!(entry.checksum, expected);
        assert!(entry.verify());
    }
}

#[test]
fn test_wal_crc32c_iscsi_contract() {
    // Vetor canônico iSCSI (RFC 3720 Apêndice B.4) para "123456789".
    assert_eq!(WalEntry::compute_checksum(b"123456789"), 0xE306_9283);

    // Entrada vazia deve resultar em 0x0000_0000.
    assert_eq!(WalEntry::compute_checksum(b""), 0x0000_0000);

    // Vetores adicionais de 32 bytes da RFC 3720 Apêndice B.4.
    assert_eq!(WalEntry::compute_checksum(&[0x00u8; 32]), 0x8A91_36AA);
    assert_eq!(WalEntry::compute_checksum(&[0xFFu8; 32]), 0x62A8_AB43);

    let ascending: Vec<u8> = (0u8..32).collect();
    assert_eq!(WalEntry::compute_checksum(&ascending), 0x46DD_794E);

    let descending: Vec<u8> = (0u8..32).rev().collect();
    assert_eq!(WalEntry::compute_checksum(&descending), 0x113F_DB5C);

    // Round-trip de serialização/desserialização com payload multi-KB (exercita caminho SIMD/largo).
    let large_payload: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
    let entry = WalEntry::new(large_payload.clone());
    assert!(entry.verify());
    let encoded = entry.to_bytes().expect("serialização WAL deve suceder");
    let mut cursor = std::io::Cursor::new(encoded);
    let decoded = WalEntry::deserialize(&mut cursor)
        .expect("desserialização WAL deve suceder")
        .expect("entrada WAL deve estar presente");
    assert_eq!(decoded, entry);
    assert_eq!(decoded.payload, large_payload);
}
