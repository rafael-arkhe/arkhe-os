"""Testes unitários e negativos fail-closed do Lab 05 — Security Headers Checker."""

from __future__ import annotations

import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from contracts.errors import SsrfBlockedError
from contracts.schemas import HeaderStatus
from labs.lab05_headers_checker.checker import SecurityHeadersChecker, _default_fetcher


def test_lab05_evaluates_headers_deterministically_with_explicit_allowlist() -> None:
    def fake_fetcher(url: str, timeout: float) -> tuple[int, dict[str, str]]:
        return (
            200,
            {
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )

    checker = SecurityHeadersChecker(
        allowlist_hosts=frozenset({"127.0.0.1"}),
        fetcher=fake_fetcher,
    )
    report = checker.inspect_url("http://127.0.0.1:8080/test")
    assert report.score == 100
    assert all(r.status == HeaderStatus.PRESENT_SECURE for r in report.results)


def test_lab05_negative_anti_ssrf_blocks_loopback_rfc1918_metadata_and_bad_schemes() -> None:
    """Teste negativo fail-closed: bloqueia SSRF para loopback, RFC1918, metadata e esquemas inválidos."""
    called = False

    def should_never_run(url: str, timeout: float) -> tuple[int, dict[str, str]]:
        nonlocal called
        called = True
        return 200, {}

    checker = SecurityHeadersChecker(
        fetcher=should_never_run,
        resolver=lambda host: ["169.254.169.254"] if host == "meta.internal" else ["192.168.1.5"],
    )

    for blocked_url in (
        "http://127.0.0.1/admin",
        "http://localhost:8000/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal",
        "http://meta.internal/token",
        "file:///etc/passwd",
        "https://user:pass@example.com/",
    ):
        with pytest.raises(SsrfBlockedError):
            checker.inspect_url(blocked_url)

    assert not called


def test_validate_url_blocks_ipv4_mapped_ipv6_and_unspecified() -> None:
    """Bloqueia IPv4-mapped IPv6 e endereço IPv6 não especificado (::) de forma fail-closed."""
    checker = SecurityHeadersChecker()
    for blocked_url in (
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:127.0.0.1]:8080/",
        "http://[::]:8080/",
    ):
        with pytest.raises(ValueError) as exc_info:
            checker.validate_url(blocked_url)
        assert isinstance(exc_info.value, SsrfBlockedError)


def test_default_fetcher_blocks_redirect_to_internal_metadata() -> None:
    """Bloqueia redirecionamento HTTP 302 para metadata interno sem seguir o destino."""
    followed_local_target = False

    class _RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return None

        def do_GET(self) -> None:
            nonlocal followed_local_target
            if self.path == "/metadata-redirect":
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/local-redirect":
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/internal-secret")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/internal-secret":
                followed_local_target = True
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self.send_error(HTTPStatus.NOT_FOUND)

    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(SsrfBlockedError):
            _default_fetcher(f"http://127.0.0.1:{port}/metadata-redirect", timeout=1.0)
        with pytest.raises(SsrfBlockedError):
            _default_fetcher(f"http://127.0.0.1:{port}/local-redirect", timeout=1.0)
    finally:
        server.shutdown()
        server.server_close()

    assert not followed_local_target
