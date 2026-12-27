-- DDL SQLite para Lab 09: Vulnerability Management Tracker
CREATE TABLE IF NOT EXISTS vulnerabilities (
    vuln_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    asset TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'remediated', 'verified')),
    remediation_plan TEXT NOT NULL,
    cve_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id TEXT NOT NULL,
    from_status TEXT NOT NULL,
    to_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    note TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    FOREIGN KEY (vuln_id) REFERENCES vulnerabilities (vuln_id)
);

CREATE INDEX IF NOT EXISTS idx_vuln_status ON vulnerabilities (status);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities (severity);
