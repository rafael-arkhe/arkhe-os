"""Testes unitários e negativos fail-closed do Lab 10 — Incident Response Lab (DFIR)."""

from __future__ import annotations

from pathlib import Path

import pytest
from contracts.errors import IntegrityViolationError
from labs.lab10_incident_response.dfir import IncidentResponseLab


def test_lab10_preserves_verifies_and_analyzes_incident_without_mutating_evidence(
    tmp_path: Path,
) -> None:
    raw_dir = tmp_path / "raw_evidence"
    raw_dir.mkdir()
    auth_log = raw_dir / "auth.log"
    original_content = (
        "2026-12-27T11:00:00Z sshd[10]: Failed password for admin from 203.0.113.55 port 4411\n"
        "2026-12-27T11:01:00Z sshd[10]: Accepted password for admin from 203.0.113.55 port 4412\n"
        "2026-12-27T11:03:00Z netmon: outbound exfil attempt to 198.51.100.200:8443\n"
    )
    auth_log.write_text(original_content, encoding="utf-8")

    manifest_path = tmp_path / "custody" / "manifest.json"
    report_dir = tmp_path / "reports"

    lab = IncidentResponseLab()
    manifest = lab.preserve_evidence(
        "INC-2026-010",
        raw_dir,
        manifest_path,
        collector="resp-dfir-01",
    )
    assert len(manifest.items) == 1

    report = lab.analyze_incident(raw_dir, manifest_path, report_dir)
    assert report.manifest_verified is True
    assert len(report.timeline) == 3
    assert "exfiltração" in report.root_cause
    assert (report_dir / "INC-2026-010_dfir_report.json").is_file()
    # Evidência bruta permanece estritamente inalterada
    assert auth_log.read_text(encoding="utf-8") == original_content


def test_lab10_negative_fails_closed_on_tampered_sha256_and_overlapping_report_dir(
    tmp_path: Path,
) -> None:
    """Teste negativo fail-closed: adulteração SHA-256 aborta análise e bloqueia escrita na pasta de evidências."""
    raw_dir = tmp_path / "raw_evidence"
    raw_dir.mkdir()
    ev = raw_dir / "syslog.log"
    ev.write_text("2026-12-27T11:00:00Z alert suspicious activity\n", encoding="utf-8")

    manifest_path = tmp_path / "custody" / "manifest.json"
    report_dir = tmp_path / "reports"

    lab = IncidentResponseLab()
    lab.preserve_evidence("INC-2026-099", raw_dir, manifest_path, collector="resp-dfir-02")

    # Bloqueia tentativa de gravar relatório dentro do diretório de evidências brutas
    with pytest.raises(IntegrityViolationError, match="não pode coincidir"):
        lab.analyze_incident(raw_dir, manifest_path, raw_dir / "relatorio_proibido")

    # Adultera 1 byte da evidência após preservação -> análise deve falhar fechado
    ev.write_text("2026-12-27T11:00:00Z alert suspicious activity!\n", encoding="utf-8")
    with pytest.raises(IntegrityViolationError, match="Adulteração detectada"):
        lab.analyze_incident(raw_dir, manifest_path, report_dir)

    # Nenhum relatório deve ter sido gravado após falha de integridade
    assert not report_dir.exists()
