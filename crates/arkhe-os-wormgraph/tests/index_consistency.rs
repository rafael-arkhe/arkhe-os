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

    let index_path = dir.path().join("index.db");

    {
        let mut wal = WriteAheadLog::open(WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        wal.append(payload_a).unwrap();
        wal.append(payload_b).unwrap();

        let mut index = SqliteIndex::open(&index_path).unwrap();
        index.insert(record_a.clone()).unwrap();
        index.insert(record_b.clone()).unwrap();
        assert_eq!(index.count().unwrap(), 2);
    }

    // Reabre o mesmo banco SQLite após reinício e confirma que CID e sequência persistem.
    {
        let (_wal, recovered) = WriteAheadLog::open_and_recover(WalConfig {
            dir: dir.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(recovered, vec![payload_a.to_vec(), payload_b.to_vec()]);

        let index = SqliteIndex::open(&index_path).unwrap();
        assert_eq!(index.count().unwrap(), 2);
        assert_eq!(index.query_by_cid(&cid_a), Some(record_a.clone()));
        assert_eq!(index.query_by_sequence(1), Some(record_a));
        assert_eq!(index.query_by_cid(&cid_b), Some(record_b.clone()));
        assert_eq!(index.query_by_sequence(2), Some(record_b));
        assert_eq!(index.query_by_sequence(999), None);
    }
}
