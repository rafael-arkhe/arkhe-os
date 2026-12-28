-- DDL SQLite para Lab 04: Home Network Monitor
CREATE TABLE IF NOT EXISTS network_devices (
    ip_address TEXT PRIMARY KEY,
    mac_address TEXT NOT NULL,
    hostname TEXT,
    open_ports_json TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    ip_address TEXT NOT NULL,
    mac_address TEXT NOT NULL,
    detail TEXT NOT NULL
);
