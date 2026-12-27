"""Testes unitários e negativos fail-closed do Lab 03 — Log Analyzer."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from contracts.errors import InputLimitError
from labs.lab03_log_analyzer.analyzer import LogAnalyzer

BASH_SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "labs"
    / "lab03_log_analyzer"
    / "scripts"
    / "analyze_auth_log.sh"
)


def test_lab03_detects_ssh_bruteforce_sudo_anomaly_and_port_scan(tmp_path: Path) -> None:
    log_file = tmp_path / "auth.log"
    lines = [
        f"Dec 27 10:00:0{i} host sshd[123]: Failed password for root from 203.0.113.10 port 5000{i} ssh2"
        for i in range(6)
    ]
    lines.append("Dec 27 10:01:00 host sudo: alice : user NOT in sudoers ; TTY=pts/0")
    for port in (22, 80, 443, 8080, 3306):
        lines.append(f"Dec 27 10:02:00 host kernel: [UFW BLOCK] SRC=198.51.100.77 DPT={port}")
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = LogAnalyzer().analyze_file(log_file)
    rule_ids = {a.rule_id for a in report.alerts}
    assert "SSH_BRUTE_FORCE" in rule_ids
    assert "SUDO_ANOMALY" in rule_ids
    assert "PORT_SCAN_DETECTED" in rule_ids


def test_lab03_negative_line_limit_and_no_payload_execution(tmp_path: Path) -> None:
    """Teste negativo fail-closed: rejeita linha acima do limite e não executa payloads no log."""
    marker = tmp_path / "pwned_marker.txt"
    malicious_log = tmp_path / "malicious.log"
    malicious_log.write_text(
        f"Dec 27 10:00:01 host sshd[99]: Failed password for $(touch {marker}) from 203.0.113.9 port 22 ssh2\n"
        f"Dec 27 10:00:02 host sudo: `;touch {marker};` : user NOT in sudoers\n",
        encoding="utf-8",
    )

    # Executa via wrapper Bash real para provar ausência de injeção/execução em nível de consumidor
    proc = subprocess.run(
        ["bash", str(BASH_SCRIPT), str(malicious_log)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert not marker.exists()

    # Linha acima do limite falha fechado (anti-ReDoS/OOM)
    oversized_log = tmp_path / "oversized.log"
    oversized_log.write_text("A" * 5000 + "\n", encoding="utf-8")
    with pytest.raises(InputLimitError, match="excede o limite"):
        LogAnalyzer(max_line_bytes=1024).analyze_file(oversized_log)
