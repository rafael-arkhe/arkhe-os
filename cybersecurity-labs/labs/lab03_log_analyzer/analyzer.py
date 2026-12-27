"""Lab 03 — Log Analyzer (Python + Bash, determinístico e fail-closed).

Invariantes fail-closed:
- Limites estritos de tamanho de arquivo, tamanho de linha e quantidade de linhas (anti-ReDoS/OOM).
- Expressões regulares lineares sem backtracking catastrófico.
- Nenhuma interpolação, eval ou execução de payloads presentes nos logs.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from contracts.errors import InputLimitError
from contracts.schemas import LogAlert, LogAnalysisReport, Severity

MAX_LINE_BYTES = 4096
MAX_LINES = 100_000
MAX_FILE_BYTES = 20 * 1024 * 1024

# Regexes simples e lineares (sem quantificadores aninhados -> anti-ReDoS)
_SSH_FAILED_RE = re.compile(
    r"sshd\[\d+\]: Failed password for (?:invalid user )?[\w.\-]+ from ([0-9a-fA-F:.]+) port \d+"
)
_SSH_INVALID_USER_RE = re.compile(r"sshd\[\d+\]: Invalid user [\w.\-]+ from ([0-9a-fA-F:.]+)")
_SUDO_FAILURE_RE = re.compile(
    r"sudo:\s+([\w.\-]+)\s*:\s*(?:user NOT in sudoers|3 incorrect password attempts|authentication failure)"
)
_PORT_SCAN_RE = re.compile(r"(?:UFW BLOCK|IPTABLES DROP).*?SRC=([0-9a-fA-F:.]+).*?DPT=(\d+)")


def _sanitize_token(value: str, max_len: int = 64) -> str:
    """Remove caracteres de controle mantendo dados de log estritamente inertes."""
    cleaned = "".join(ch for ch in value if ch.isprintable() and ch not in "\r\n\t")
    return cleaned[:max_len]


class LogAnalyzer:
    """Analisador determinístico de logs Linux (SSH brute force, sudo anômalo, varreduras)."""

    def __init__(
        self,
        *,
        ssh_bruteforce_threshold: int = 5,
        scan_ports_threshold: int = 5,
        max_line_bytes: int = MAX_LINE_BYTES,
        max_lines: int = MAX_LINES,
        max_file_bytes: int = MAX_FILE_BYTES,
    ) -> None:
        self._ssh_threshold = ssh_bruteforce_threshold
        self._scan_ports_threshold = scan_ports_threshold
        self._max_line_bytes = max_line_bytes
        self._max_lines = max_lines
        self._max_file_bytes = max_file_bytes

    def analyze_file(self, log_path: Path) -> LogAnalysisReport:
        if not log_path.exists() or not log_path.is_file():
            raise InputLimitError(f"Arquivo de log não encontrado: {log_path}")

        file_size = log_path.stat().st_size
        if file_size > self._max_file_bytes:
            raise InputLimitError(
                f"Arquivo de log excede o limite de {self._max_file_bytes} bytes (fail-closed)."
            )

        ssh_failures: Counter[str] = Counter()
        invalid_users: Counter[str] = Counter()
        sudo_anomalies: Counter[str] = Counter()
        scan_ports_by_ip: dict[str, set[str]] = {}
        lines_processed = 0

        with log_path.open("rb") as handle:
            for line_num, raw_line in enumerate(handle, start=1):
                if line_num > self._max_lines:
                    raise InputLimitError(
                        f"Quantidade de linhas excede o limite de {self._max_lines} (fail-closed)."
                    )
                if len(raw_line) > self._max_line_bytes:
                    raise InputLimitError(
                        f"Linha {line_num} excede o limite de {self._max_line_bytes} bytes (fail-closed)."
                    )
                line = raw_line.decode("utf-8", errors="replace")
                lines_processed += 1

                if match := _SSH_FAILED_RE.search(line):
                    ssh_failures[_sanitize_token(match.group(1))] += 1
                elif match := _SSH_INVALID_USER_RE.search(line):
                    invalid_users[_sanitize_token(match.group(1))] += 1

                if match := _SUDO_FAILURE_RE.search(line):
                    sudo_anomalies[_sanitize_token(match.group(1))] += 1

                if match := _PORT_SCAN_RE.search(line):
                    ip = _sanitize_token(match.group(1))
                    port = _sanitize_token(match.group(2), max_len=10)
                    scan_ports_by_ip.setdefault(ip, set()).add(port)

        alerts: list[LogAlert] = []
        for ip, count in sorted(ssh_failures.items()):
            if count >= self._ssh_threshold:
                alerts.append(
                    LogAlert(
                        rule_id="SSH_BRUTE_FORCE",
                        severity=Severity.HIGH,
                        source_ip=ip,
                        count=count,
                        summary=f"Possível força bruta SSH detectada a partir de {ip} ({count} falhas).",
                    )
                )

        for ip, count in sorted(invalid_users.items()):
            if count >= self._ssh_threshold:
                alerts.append(
                    LogAlert(
                        rule_id="SSH_INVALID_USER_SWEEP",
                        severity=Severity.MEDIUM,
                        source_ip=ip,
                        count=count,
                        summary=f"Enumeração de usuários SSH inválidos a partir de {ip} ({count} tentativas).",
                    )
                )

        for user, count in sorted(sudo_anomalies.items()):
            alerts.append(
                LogAlert(
                    rule_id="SUDO_ANOMALY",
                    severity=Severity.HIGH,
                    source_ip=None,
                    count=count,
                    summary=f"Atividade anômala de sudo para a conta '{user}' ({count} ocorrências).",
                )
            )

        for ip, ports in sorted(scan_ports_by_ip.items()):
            if len(ports) >= self._scan_ports_threshold:
                alerts.append(
                    LogAlert(
                        rule_id="PORT_SCAN_DETECTED",
                        severity=Severity.MEDIUM,
                        source_ip=ip,
                        count=len(ports),
                        summary=f"Varredura de portas detectada a partir de {ip} ({len(ports)} portas distintas).",
                    )
                )

        return LogAnalysisReport(
            source_name=log_path.name,
            lines_processed=lines_processed,
            alerts=tuple(alerts),
        )
