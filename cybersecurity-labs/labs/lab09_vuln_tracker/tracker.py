"""Lab 09 — Vulnerability Management Tracker (SQLite + adaptador/DDL PostgreSQL).

Invariantes fail-closed:
- Queries SQL 100% parametrizadas (zero interpolação de strings).
- Validação estrita de schema com rejeição de campos desconhecidos (SchemaValidationError).
- Máquina de estados auditada (open -> in_progress -> remediated -> verified) com bloqueio
  de transições inválidas (InvalidStateTransitionError).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from contracts.errors import (
    InvalidStateTransitionError,
    SchemaValidationError,
)
from contracts.schemas import (
    VALID_VULN_TRANSITIONS,
    VULN_CREATE_FIELDS,
    Severity,
    VulnerabilityRecord,
    VulnerabilityStatus,
    reject_unknown_fields,
)

_SQL_DIR = Path(__file__).resolve().parents[2] / "contracts" / "sql"
_SQLITE_DDL_PATH = _SQL_DIR / "vuln_tracker_sqlite.sql"
_POSTGRES_DDL_PATH = _SQL_DIR / "vuln_tracker_postgresql.sql"


class PostgresQueryBuilder:
    """Construtor de queries 100% parametrizadas (%s) e DDL canônico PostgreSQL."""

    @staticmethod
    def ddl() -> str:
        return _POSTGRES_DDL_PATH.read_text(encoding="utf-8")

    @staticmethod
    def insert_finding_query(
        record: VulnerabilityRecord,
    ) -> tuple[str, tuple[Any, ...]]:
        sql = (
            "INSERT INTO vulnerabilities "
            "(vuln_id, title, asset, severity, status, remediation_plan, cve_id, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"
        )
        params = (
            record.vuln_id,
            record.title,
            record.asset,
            record.severity.value,
            record.status.value,
            record.remediation_plan,
            record.cve_id,
            record.created_at,
            record.updated_at,
        )
        return sql, params

    @staticmethod
    def transition_status_query(
        vuln_id: str, new_status: VulnerabilityStatus, updated_at: str
    ) -> tuple[str, tuple[Any, ...]]:
        sql = "UPDATE vulnerabilities SET status = %s, updated_at = %s WHERE vuln_id = %s"
        return sql, (new_status.value, updated_at, vuln_id)


class VulnerabilityTracker:
    """Gerenciador de vulnerabilidades com persistência SQLite e paridade PostgreSQL."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        ddl = _SQLITE_DDL_PATH.read_text(encoding="utf-8")
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self._db_path) as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executescript(ddl)
            conn.commit()

    def create_finding(self, payload: Mapping[str, Any]) -> VulnerabilityRecord:
        reject_unknown_fields(payload, VULN_CREATE_FIELDS, "VulnerabilityCreate")

        required = ("vuln_id", "title", "asset", "severity", "remediation_plan")
        for key in required:
            val = payload.get(key)
            if not isinstance(val, str) or not val.strip():
                raise SchemaValidationError(
                    f"VulnerabilityCreate: campo obrigatório '{key}' ausente ou inválido."
                )

        try:
            severity = Severity(payload["severity"])
        except ValueError as exc:
            raise SchemaValidationError(
                f"VulnerabilityCreate: severidade inválida '{payload['severity']}'."
            ) from exc

        raw_cve = payload.get("cve_id")
        if raw_cve is not None and not isinstance(raw_cve, str):
            raise SchemaValidationError("VulnerabilityCreate: 'cve_id' deve ser string ou nulo.")

        now = datetime.now(timezone.utc).isoformat()
        record = VulnerabilityRecord(
            vuln_id=payload["vuln_id"].strip(),
            title=payload["title"].strip(),
            asset=payload["asset"].strip(),
            severity=severity,
            status=VulnerabilityStatus.OPEN,
            remediation_plan=payload["remediation_plan"].strip(),
            cve_id=raw_cve.strip() if isinstance(raw_cve, str) and raw_cve.strip() else None,
            created_at=now,
            updated_at=now,
        )

        with sqlite3.connect(self._db_path) as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(
                "INSERT INTO vulnerabilities "
                "(vuln_id, title, asset, severity, status, remediation_plan, cve_id, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.vuln_id,
                    record.title,
                    record.asset,
                    record.severity.value,
                    record.status.value,
                    record.remediation_plan,
                    record.cve_id,
                    record.created_at,
                    record.updated_at,
                ),
            )
            conn.commit()
        return record

    def get_finding(self, vuln_id: str) -> VulnerabilityRecord | None:
        with sqlite3.connect(self._db_path) as conn:
            row = conn.execute(
                "SELECT vuln_id, title, asset, severity, status, remediation_plan, "
                "cve_id, created_at, updated_at FROM vulnerabilities WHERE vuln_id = ?",
                (vuln_id,),
            ).fetchone()
        if row is None:
            return None
        return VulnerabilityRecord(
            vuln_id=str(row[0]),
            title=str(row[1]),
            asset=str(row[2]),
            severity=Severity(str(row[3])),
            status=VulnerabilityStatus(str(row[4])),
            remediation_plan=str(row[5]),
            cve_id=str(row[6]) if row[6] is not None else None,
            created_at=str(row[7]),
            updated_at=str(row[8]),
        )

    def search_by_asset(self, asset: str) -> list[VulnerabilityRecord]:
        """Busca parametrizada por ativo (imune a SQL injection)."""
        with sqlite3.connect(self._db_path) as conn:
            rows = conn.execute(
                "SELECT vuln_id, title, asset, severity, status, remediation_plan, "
                "cve_id, created_at, updated_at FROM vulnerabilities WHERE asset = ? ORDER BY vuln_id",
                (asset,),
            ).fetchall()
        return [
            VulnerabilityRecord(
                vuln_id=str(r[0]),
                title=str(r[1]),
                asset=str(r[2]),
                severity=Severity(str(r[3])),
                status=VulnerabilityStatus(str(r[4])),
                remediation_plan=str(r[5]),
                cve_id=str(r[6]) if r[6] is not None else None,
                created_at=str(r[7]),
                updated_at=str(r[8]),
            )
            for r in rows
        ]

    def transition_status(
        self,
        vuln_id: str,
        new_status: VulnerabilityStatus,
        *,
        actor: str,
        note: str,
    ) -> VulnerabilityRecord:
        if not actor.strip() or not note.strip():
            raise SchemaValidationError("Transição de status exige 'actor' e 'note' preenchidos.")

        current = self.get_finding(vuln_id)
        if current is None:
            raise SchemaValidationError(f"Vulnerabilidade não encontrada: '{vuln_id}'.")

        allowed = VALID_VULN_TRANSITIONS[current.status]
        if new_status not in allowed:
            raise InvalidStateTransitionError(
                f"Transição inválida para '{vuln_id}': "
                f"'{current.status.value}' -> '{new_status.value}' bloqueada (fail-closed)."
            )

        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self._db_path) as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(
                "UPDATE vulnerabilities SET status = ?, updated_at = ? WHERE vuln_id = ?",
                (new_status.value, now, vuln_id),
            )
            conn.execute(
                "INSERT INTO vulnerability_audit_log "
                "(vuln_id, from_status, to_status, actor, note, changed_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (vuln_id, current.status.value, new_status.value, actor.strip(), note.strip(), now),
            )
            conn.commit()

        updated = self.get_finding(vuln_id)
        assert updated is not None
        return updated

    def get_audit_log(self, vuln_id: str) -> list[dict[str, str]]:
        with sqlite3.connect(self._db_path) as conn:
            rows = conn.execute(
                "SELECT from_status, to_status, actor, note, changed_at "
                "FROM vulnerability_audit_log WHERE vuln_id = ? ORDER BY id",
                (vuln_id,),
            ).fetchall()
        return [
            {
                "from_status": str(r[0]),
                "to_status": str(r[1]),
                "actor": str(r[2]),
                "note": str(r[3]),
                "changed_at": str(r[4]),
            }
            for r in rows
        ]
