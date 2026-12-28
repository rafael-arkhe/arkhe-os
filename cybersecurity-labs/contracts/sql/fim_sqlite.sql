-- DDL SQLite para Lab 02: File Integrity Monitor (FIM)
CREATE TABLE IF NOT EXISTS fim_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fim_baseline (
    relative_path TEXT PRIMARY KEY,
    sha256_hex TEXT NOT NULL CHECK (length(sha256_hex) = 64),
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    mtime_ns INTEGER NOT NULL CHECK (mtime_ns >= 0)
);
