-- DDL PostgreSQL para Lab 09: Vulnerability Management Tracker
CREATE TABLE IF NOT EXISTS vulnerabilities (
    vuln_id VARCHAR(64) PRIMARY KEY,
    title TEXT NOT NULL,
    asset VARCHAR(255) NOT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status VARCHAR(16) NOT NULL CHECK (status IN ('open', 'in_progress', 'remediated', 'verified')),
    remediation_plan TEXT NOT NULL,
    cve_id VARCHAR(32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vulnerability_audit_log (
    id BIGSERIAL PRIMARY KEY,
    vuln_id VARCHAR(64) NOT NULL REFERENCES vulnerabilities (vuln_id) ON DELETE RESTRICT,
    from_status VARCHAR(16) NOT NULL CHECK (from_status IN ('open', 'in_progress', 'remediated', 'verified')),
    to_status VARCHAR(16) NOT NULL CHECK (to_status IN ('open', 'in_progress', 'remediated', 'verified')),
    actor VARCHAR(128) NOT NULL,
    note TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vuln_status ON vulnerabilities (status);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS idx_vuln_audit_vuln_id ON vulnerability_audit_log (vuln_id);
