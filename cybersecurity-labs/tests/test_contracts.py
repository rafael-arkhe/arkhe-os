"""Testes de contratos fechados, schemas tipados e paridade DDL SQLite/PostgreSQL."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from contracts.errors import SchemaValidationError
from contracts.schemas import VALID_VULN_TRANSITIONS, Severity, SiemEvent, VulnerabilityStatus

SQL_DIR = Path(__file__).resolve().parents[1] / "contracts" / "sql"


def test_sqlite_ddl_files_execute_cleanly() -> None:
    for filename in ("fim_sqlite.sql", "network_sqlite.sql", "vuln_tracker_sqlite.sql"):
        ddl = (SQL_DIR / filename).read_text(encoding="utf-8")
        conn = sqlite3.connect(":memory:")
        conn.executescript(ddl)
        conn.close()


def test_postgresql_ddl_has_constraints_and_indexes() -> None:
    vuln_pg = (SQL_DIR / "vuln_tracker_postgresql.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS vulnerabilities" in vuln_pg
    assert "CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info'))" in vuln_pg
    assert "CHECK (status IN ('open', 'in_progress', 'remediated', 'verified'))" in vuln_pg
    assert "ON DELETE RESTRICT" in vuln_pg

    ir_pg = (SQL_DIR / "incident_response_postgresql.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS incident_cases" in ir_pg
    assert "CREATE TABLE IF NOT EXISTS incident_evidence" in ir_pg
    assert "sha256_hex CHAR(64) NOT NULL" in ir_pg


def test_siem_event_rejects_unknown_field() -> None:
    with pytest.raises(SchemaValidationError, match="campos desconhecidos"):
        SiemEvent.from_dict(
            {
                "event_id": "evt-1",
                "timestamp": "2026-12-27T12:00:00Z",
                "source": "sshd",
                "event_type": "auth_failure",
                "severity": Severity.HIGH.value,
                "host": "web-01",
                "message": "Falha de autenticação",
                "unexpected_extra": "blocked",
            }
        )


def test_vulnerability_state_machine_is_closed() -> None:
    assert VALID_VULN_TRANSITIONS[VulnerabilityStatus.VERIFIED] == frozenset()
    assert VulnerabilityStatus.VERIFIED not in VALID_VULN_TRANSITIONS[VulnerabilityStatus.OPEN]
