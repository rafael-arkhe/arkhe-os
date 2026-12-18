use arkhe_os_wormgraph::cid::compute_cid_v1;
use arkhe_os_wormgraph::index::sqlite::{EventIndexRecord, SqliteIndex};
use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog};
use tempfile::tempdir;

#[test]
fn test_index_consistency_with_cid() {
    let payload = b"wormgraph-event-data";
    let cid = compute_cid_v1(payload);

    let mut index = SqliteIndex::new();
    let record = EventIndexRecord {
        sequence: 1,
        kind: 100,
        timestamp_ns: 1700000000000000000,
        cid: cid.clone(),
        record_hash: vec![1, 2, 3],
        payload_hash: vec![4, 5, 6],
    };

    index.insert(record.clone()).expect("Insert should succeed");

    let queried = index
        .query_by_cid(&cid)
        .expect("Record must be found by CID O(1)");
    assert_eq!(queried.cid, cid);
    assert_eq!(queried.sequence, 1);

    let dup_err = index
        .insert(EventIndexRecord {
            sequence: 2,
            ..record
        })
        .expect_err("Duplicate CID must be rejected");
    assert!(dup_err.contains("Duplicate CID in index"));
}

#[test]
fn test_sqlite_index_persists_across_restarts_with_wal_store() {
    let dir = tempdir().unwrap();
    let payload_a = b"persisted-event-a";
    let payload_b = b"persisted-event-b";
    let cid_a = compute_cid_v1(payload_a);
    let cid_b = compute_cid_v1(payload_b);

    let record_a = EventIndexRecord {
        sequence: 1,
        kind: 10,
        timestamp_ns: 1_700_000_001,
        cid: cid_a.clone(),
        record_hash: vec![10, 11, 12],
        payload_hash: vec![20, 21, 22],
    };
    let record_b = EventIndexRecord {
        sequence: 2,
        kind: 20,
        timestamp_ns: 1_700_000_002,
        cid: cid_b.clone(),
        record_hash: vec![30, 31, 32],
        payload_hash: vec![40, 41, 42],
    };

    {
        let mut wal = WriteAheadLog::open(WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        wal.append(payload_a).unwrap();
        wal.append(payload_b).unwrap();

        let mut index = wal.index();
        index.insert(record_a.clone()).unwrap();
        index.insert(record_b.clone()).unwrap();
        assert_eq!(index.count().unwrap(), 2);
    }

    // Reabre o mesmo banco SQLite após reinício e confirma que CID e sequência persistem.
    {
        let wal = WriteAheadLog::open(WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        let index = wal.index();
        assert_eq!(index.count().unwrap(), 2);
        assert_eq!(index.query_by_cid(&cid_a), Some(record_a.clone()));
        assert_eq!(index.query_by_sequence(1), Some(record_a));
        assert_eq!(index.query_by_cid(&cid_b), Some(record_b.clone()));
        assert_eq!(index.query_by_sequence(2), Some(record_b));
        assert_eq!(index.query_by_sequence(999), None);
    }
}

#[test]
fn test_sqlite_index_insert_batch_if_absent_is_idempotent() {
    let mut index = SqliteIndex::new();
    assert_eq!(index.insert_batch_if_absent(&[]).unwrap(), 0);

    let records: Vec<EventIndexRecord> = (0..10)
        .map(|i| {
            let payload = format!("batch-event-{i}");
            EventIndexRecord {
                sequence: i,
                kind: 1,
                timestamp_ns: 1_700_000_000 + i,
                cid: compute_cid_v1(payload.as_bytes()),
                record_hash: vec![i as u8; 32],
                payload_hash: blake3::hash(payload.as_bytes()).as_bytes().to_vec(),
            }
        })
        .collect();

    assert_eq!(index.insert_batch_if_absent(&records[..6]).unwrap(), 6);
    assert_eq!(index.count().unwrap(), 6);

    // Reenvia registros 0..6 (já existentes) junto com 6..10 (novos).
    assert_eq!(index.insert_batch_if_absent(&records).unwrap(), 4);
    assert_eq!(index.count().unwrap(), 10);

    // Reenvio completo não deve inserir duplicatas.
    assert_eq!(index.insert_batch_if_absent(&records).unwrap(), 0);
    assert_eq!(index.count().unwrap(), 10);
}
