"""Testes unitários e negativos fail-closed do Lab 07 — Phishing Awareness Simulator."""

from __future__ import annotations

import socket
import threading
import urllib.parse
import urllib.request
from email.message import Message
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest
from contracts.errors import ScopeViolationError
from labs.lab06_mini_siem.compose_validator import validate_compose_hardening
from labs.lab07_phishing_sim.simulator import (
    MAX_CONTENT_LENGTH_BYTES,
    PhishingAwarenessSimulator,
    create_local_server,
)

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


def _send_raw_http(port: int, payload: bytes) -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
    status_line = response.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    parts = status_line.split()
    assert len(parts) >= 2 and parts[1].isdigit(), f"Resposta HTTP inesperada: {status_line!r}"
    return int(parts[1])


def test_do_post_rejects_negative_or_non_numeric_content_length() -> None:
    """Rejeita Content-Length negativo, não numérico ou acima do limite com 400/413 sem rfile.read(-1)."""
    server = create_local_server(host="127.0.0.1", port=0)

    # 1. Verificação unitária direta do handler garantindo que rfile.read nunca é chamado com -1.
    class _SpyRFile:
        def __init__(self) -> None:
            self.read_calls: list[int] = []

        def read(self, size: int = -1) -> bytes:
            self.read_calls.append(size)
            return b""

    for raw_length, expected_status in (
        ("-1", HTTPStatus.BAD_REQUEST),
        ("abc", HTTPStatus.BAD_REQUEST),
        ("", HTTPStatus.BAD_REQUEST),
        ("+10", HTTPStatus.BAD_REQUEST),
        (str(MAX_CONTENT_LENGTH_BYTES + 1), HTTPStatus.REQUEST_ENTITY_TOO_LARGE),
    ):
        handler_cls: Any = server.RequestHandlerClass
        handler: Any = handler_cls.__new__(handler_cls)
        headers = Message()
        headers["Content-Length"] = raw_length
        spy_rfile = _SpyRFile()
        recorded_errors: list[int] = []

        handler.headers = headers
        handler.rfile = spy_rfile
        handler.send_error = lambda code, message=None, explain=None: recorded_errors.append(
            int(code)
        )

        handler.do_POST()
        assert spy_rfile.read_calls == [], (
            f"rfile.read foi chamado indevidamente: {spy_rfile.read_calls}"
        )
        assert recorded_errors == [int(expected_status)]

    # 2. Verificação de integração via socket TCP local contra create_local_server.
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cases = (
            (
                b"POST /simulate HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: -1\r\n"
                b"Connection: close\r\n\r\n",
                400,
            ),
            (
                b"POST /simulate HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: abc\r\n"
                b"Connection: close\r\n\r\n",
                400,
            ),
            (
                b"POST /simulate HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: +10\r\n"
                b"Connection: close\r\n\r\n",
                400,
            ),
            (
                b"POST /simulate HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 5\r\n"
                b"Content-Length: 10\r\n"
                b"Connection: close\r\n\r\n"
                b"hello",
                400,
            ),
            (
                b"POST /simulate HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n"
                b"0\r\n\r\n",
                400,
            ),
            (
                f"POST /simulate HTTP/1.1\r\n"
                f"Host: 127.0.0.1\r\n"
                f"Content-Length: {MAX_CONTENT_LENGTH_BYTES + 1}\r\n"
                f"Connection: close\r\n\r\n".encode("ascii"),
                413,
            ),
        )
        for raw_request, expected_status_code in cases:
            assert _send_raw_http(port, raw_request) == expected_status_code
    finally:
        server.shutdown()
        server.server_close()
