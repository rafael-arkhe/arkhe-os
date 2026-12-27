-- DDL PostgreSQL para Lab 10: Incident Response Lab (DFIR)
CREATE TABLE IF NOT EXISTS incident_cases (
    incident_id VARCHAR(64) PRIMARY KEY,
    collected_at TIMESTAMPTZ NOT NULL,
    collector VARCHAR(128) NOT NULL,
    manifest_sha256 CHAR(64) NOT NULL,
    root_cause TEXT NOT NULL,
    status VARCHAR(32) NOT NULL CHECK (status IN ('triaged', 'contained', 'eradicated', 'recovered', 'closed'))
);

CREATE TABLE IF NOT EXISTS incident_evidence (
    id BIGSERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL REFERENCES incident_cases (incident_id) ON DELETE RESTRICT,
    relative_path TEXT NOT NULL,
    sha256_hex CHAR(64) NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    preserved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (incident_id, relative_path)
);

CREATE TABLE IF NOT EXISTS incident_timeline (
    id BIGSERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL REFERENCES incident_cases (incident_id) ON DELETE RESTRICT,
    event_ts TIMESTAMPTZ NOT NULL,
    source VARCHAR(64) NOT NULL,
    description TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_evidence_case ON incident_evidence (incident_id);
CREATE INDEX IF NOT EXISTS idx_incident_timeline_case ON incident_timeline (incident_id, event_ts);
