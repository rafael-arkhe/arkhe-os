"""Testes unitários e negativos fail-closed do Lab 09 — Vulnerability Management Tracker."""

from __future__ import annotations

from pathlib import Path

import pytest
from contracts.errors import InvalidStateTransitionError, SchemaValidationError
from contracts.schemas import VulnerabilityStatus
from labs.lab09_vuln_tracker.tracker import PostgresQueryBuilder, VulnerabilityTracker


def test_lab09_lifecycle_audit_log_and_postgres_query_parity(tmp_path: Path) -> None:
    tracker = VulnerabilityTracker(tmp_path / "vulns.db")
    created = tracker.create_finding(
        {
            "vuln_id": "VULN-2026-001",
            "title": "TLS 1.0 habilitado no gateway",
            "asset": "gateway-prod-01",
            "severity": "high",
            "remediation_plan": "Desabilitar TLS 1.0/1.1 e exigir TLS 1.3.",
            "cve_id": "CVE-2026-0001",
        }
    )
    assert created.status == VulnerabilityStatus.OPEN

    in_prog = tracker.transition_status(
        "VULN-2026-001",
        VulnerabilityStatus.IN_PROGRESS,
        actor="analista-sec",
        note="Patch em homologação.",
    )
    assert in_prog.status == VulnerabilityStatus.IN_PROGRESS

    remediated = tracker.transition_status(
        "VULN-2026-001",
        VulnerabilityStatus.REMEDIATED,
        actor="eng-infra",
        note="TLS 1.3 aplicado em produção.",
    )
    assert remediated.status == VulnerabilityStatus.REMEDIATED

    verified = tracker.transition_status(
        "VULN-2026-001",
        VulnerabilityStatus.VERIFIED,
        actor="auditor-sec",
        note="Revalidação confirmada sem regressão.",
    )
    assert verified.status == VulnerabilityStatus.VERIFIED

    audit = tracker.get_audit_log("VULN-2026-001")
    assert len(audit) == 3
    assert [e["to_status"] for e in audit] == ["in_progress", "remediated", "verified"]

    # Paridade de queries parametrizadas PostgreSQL (%s)
    pg_sql, pg_params = PostgresQueryBuilder.insert_finding_query(verified)
    assert "%s" in pg_sql
    assert len(pg_params) == 9
    assert "CREATE TABLE IF NOT EXISTS vulnerabilities" in PostgresQueryBuilder.ddl()


def test_lab09_negative_blocks_sqli_unknown_fields_and_invalid_transitions(tmp_path: Path) -> None:
    """Teste negativo fail-closed: neutraliza SQLi, rejeita campo desconhecido e bloqueia transição inválida."""
    tracker = VulnerabilityTracker(tmp_path / "vulns.db")

    # 1. Campo desconhecido rejeitado
    with pytest.raises(SchemaValidationError, match="campos desconhecidos"):
        tracker.create_finding(
            {
                "vuln_id": "VULN-BAD",
                "title": "Teste",
                "asset": "srv-01",
                "severity": "low",
                "remediation_plan": "Atualizar pacote.",
                "injected_extra": "drop table",
            }
        )

    # 2. SQL injection em criação e busca é tratado como dado inerte (100% parametrizado)
    tracker.create_finding(
        {
            "vuln_id": "VULN-SAFE-1",
            "title": "Achado legítimo",
            "asset": "api-01",
            "severity": "medium",
            "remediation_plan": "Aplicar correção.",
        }
    )
    sqli_payload = "api-01' OR '1'='1'; DROP TABLE vulnerabilities; --"
    assert tracker.search_by_asset(sqli_payload) == []
    # Confirma que a tabela continua intacta após payload SQLi
    assert tracker.get_finding("VULN-SAFE-1") is not None

    # 3. Transição inválida bloqueada (open -> verified não é permitida)
    with pytest.raises(InvalidStateTransitionError, match="Transição inválida"):
        tracker.transition_status(
            "VULN-SAFE-1",
            VulnerabilityStatus.VERIFIED,
            actor="atacante",
            note="Tentativa de pular etapas.",
        )
