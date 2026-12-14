CREATE TABLE IF NOT EXISTS events (
    sequence INTEGER PRIMARY KEY,
    kind INTEGER NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    cid TEXT NOT NULL UNIQUE,
    record_hash BLOB NOT NULL,
    payload_hash BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cid ON events(cid);
CREATE INDEX IF NOT EXISTS idx_timestamp ON events(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_kind ON events(kind);
