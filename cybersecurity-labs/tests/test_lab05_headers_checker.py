"""Testes unitários e negativos fail-closed do Lab 05 — Security Headers Checker."""

from __future__ import annotations

import io
import socket
import ssl
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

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


def test_lab05_negative_blocks_ipv6_unspecified_and_ipv4_mapped_addresses() -> None:
    """Teste negativo fail-closed: bloqueia IPv6 não especificado (::), IPv4-mapped e localhost com ponto final."""
    called = False

    def should_never_run(url: str, timeout: float) -> tuple[int, dict[str, str]]:
        nonlocal called
        called = True
        return 200, {}

    resolved_map: dict[str, list[str]] = {
        "unspec6.example": ["::"],
        "mapped-loopback.example": ["::ffff:127.0.0.1"],
        "mapped-metadata.example": ["::ffff:169.254.169.254"],
        "mapped-rfc1918.example": ["::ffff:10.0.0.1"],
        "nat64.example": ["64:ff9b::169.254.169.254"],
        "reserved4.example": ["240.0.0.1"],
    }

    checker = SecurityHeadersChecker(
        fetcher=should_never_run,
        resolver=lambda host: resolved_map[host],
    )

    for blocked_url in (
        "http://[::]/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:10.0.0.1]/internal",
        "http://localhost./",
        "http://unspec6.example/",
        "http://mapped-loopback.example/",
        "http://mapped-metadata.example/",
        "http://mapped-rfc1918.example/",
        "http://nat64.example/",
        "http://reserved4.example/",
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


def test_lab05_default_fetcher_blocks_ssrf_redirect_and_redirect_loop() -> None:
    """Teste de integração: _default_fetcher bloqueia redirecionamentos 3xx, SSRF ou loops."""

    class _RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return None

        def do_GET(self) -> None:
            if self.path == "/to-metadata":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            if self.path == "/to-file":
                self.send_response(302)
                self.send_header("Location", "file:///etc/passwd")
                self.end_headers()
                return
            if self.path == "/to-ipv6-mapped":
                self.send_response(302)
                self.send_header("Location", "http://[::ffff:127.0.0.1]/admin")
                self.end_headers()
                return
            if self.path == "/loop":
                self.send_response(302)
                self.send_header("Location", "/loop")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        checker = SecurityHeadersChecker(
            allowlist_hosts=frozenset({"127.0.0.1"}),
            timeout_seconds=1.0,
        )
        for path in ("/to-metadata", "/to-file", "/to-ipv6-mapped", "/loop"):
            with pytest.raises(SsrfBlockedError):
                checker.inspect_url(f"http://127.0.0.1:{port}{path}")
    finally:
        server.shutdown()
        server.server_close()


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
            _default_fetcher(
                f"http://127.0.0.1:{port}/metadata-redirect",
                timeout=1.0,
                allowlist_hosts=frozenset({"127.0.0.1"}),
            )
        with pytest.raises(SsrfBlockedError):
            _default_fetcher(
                f"http://127.0.0.1:{port}/local-redirect",
                timeout=1.0,
                allowlist_hosts=frozenset({"127.0.0.1"}),
            )
    finally:
        server.shutdown()
        server.server_close()

    assert not followed_local_target


def test_default_fetcher_pins_resolved_ip_against_dns_rebinding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor anti-DNS-rebinding: segunda resolução retorna 169.254.169.254, mas socket fixa o IP validado."""
    public_ip = "93.184.216.34"
    rebinding_ip = "169.254.169.254"

    raw_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Security-Policy: default-src 'self'\r\n"
        b"Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
        b"X-Frame-Options: DENY\r\n"
        b"X-Content-Type-Options: nosniff\r\n"
        b"Referrer-Policy: no-referrer\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    resolve_calls = 0
    connected_addrs: list[tuple[Any, ...]] = []
    sent_payloads: list[bytes] = []
    sni_hostnames: list[str | None] = []

    def fake_getaddrinfo(
        host: str,
        port: Any,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> list[tuple[Any, ...]]:
        nonlocal resolve_calls
        resolve_calls += 1
        ip = public_ip if resolve_calls == 1 else rebinding_ip
        resolved_port = 0 if port is None else int(port)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, resolved_port))]

    class _FakeSocket:
        def __init__(
            self, family: int = socket.AF_INET, type: int = socket.SOCK_STREAM, proto: int = 0
        ) -> None:
            self.family = family
            self.type = type
            self.proto = proto
            self._timeout: float | None = None

        def settimeout(self, timeout: float | None) -> None:
            self._timeout = timeout

        def setsockopt(self, *args: Any, **kwargs: Any) -> None:
            return None

        def connect(self, address: tuple[Any, ...]) -> None:
            connected_addrs.append(address)

        def sendall(self, data: bytes) -> None:
            sent_payloads.append(bytes(data))

        def makefile(self, mode: str = "r", *args: Any, **kwargs: Any) -> io.BytesIO:
            return io.BytesIO(raw_response)

        def close(self) -> None:
            return None

    def fake_wrap_socket(
        self: ssl.SSLContext,
        sock: Any,
        *,
        server_hostname: str | None = None,
        **kwargs: Any,
    ) -> Any:
        sni_hostnames.append(server_hostname)
        return sock

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "socket", _FakeSocket)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", fake_wrap_socket)

    # 1) HTTP via SecurityHeadersChecker (usando _default_fetcher)
    checker = SecurityHeadersChecker(timeout_seconds=2.0)
    report = checker.inspect_url("http://rebind.example/headers?check=1")
    assert report.http_status == 200
    assert report.score == 100
    assert resolve_calls == 1
    assert connected_addrs == [(public_ip, 80)]
    assert all(addr[0] != rebinding_ip for addr in connected_addrs)
    http_request = b"".join(sent_payloads)
    assert b"GET /headers?check=1 HTTP/1.1\r\n" in http_request
    assert b"Host: rebind.example\r\n" in http_request

    # 2) HTTPS direto via _default_fetcher (preservando Host e server_hostname/SNI)
    resolve_calls = 0
    connected_addrs.clear()
    sent_payloads.clear()
    sni_hostnames.clear()

    status, headers = _default_fetcher("https://rebind.example:8443/secure", 2.0)
    assert status == 200
    assert headers["X-Frame-Options"] == "DENY"
    assert resolve_calls == 1
    assert connected_addrs == [(public_ip, 8443)]
    assert sni_hostnames == ["rebind.example"]
    https_request = b"".join(sent_payloads)
    assert b"GET /secure HTTP/1.1\r\n" in https_request
    assert b"Host: rebind.example:8443\r\n" in https_request
