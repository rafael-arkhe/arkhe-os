"""Testes unitários e negativos fail-closed do Lab 07 — Phishing Awareness Simulator."""

from __future__ import annotations

import threading
import urllib.parse
import urllib.request
from pathlib import Path

import pytest
from contracts.errors import ScopeViolationError
from labs.lab06_mini_siem.compose_validator import validate_compose_hardening
from labs.lab07_phishing_sim.simulator import PhishingAwarenessSimulator, create_local_server

LAB07_DIR = Path(__file__).resolve().parents[1] / "labs" / "lab07_phishing_sim"


def test_lab07_renders_ptbr_html_and_hardened_compose() -> None:
    sim = PhishingAwarenessSimulator()
    html = sim.render_page()
    assert '<html lang="pt-BR">' in html
    assert validate_compose_hardening(LAB07_DIR / "docker-compose.yml") == []


def test_lab07_negative_zero_credential_persistence_or_echo_and_loopback_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Teste negativo fail-closed: zero gravação, zero log, zero eco de credenciais e bind apenas 127.0.0.1."""
    monkeypatch.chdir(tmp_path)

    # Rejeita bind fora de 127.0.0.1
    with pytest.raises(ScopeViolationError, match="127.0.0.1"):
        create_local_server(host="0.0.0.0", port=0)

    secret_user = "usuario.teste.sigiloso@exemplo.local"
    secret_pass = "SenhaSuperSecreta#998877"

    server = create_local_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        form_data = urllib.parse.urlencode(
            {
                "scenario_id": "urgent-password-reset",
                "demo_user": secret_user,
                "demo_code": secret_pass,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/simulate",
            data=form_data,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
            body = resp.read().decode("utf-8")
            assert resp.status == 200
            assert '"stored_credentials": false' in body
            assert secret_user not in body
            assert secret_pass not in body
    finally:
        server.shutdown()
        server.server_close()

    # Zero arquivos criados e zero vazamento em stdout/stderr
    assert list(tmp_path.iterdir()) == []
    captured = capsys.readouterr()
    assert secret_user not in captured.out + captured.err
    assert secret_pass not in captured.out + captured.err
