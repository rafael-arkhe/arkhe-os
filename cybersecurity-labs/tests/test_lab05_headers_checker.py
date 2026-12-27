"""Testes unitários e negativos fail-closed do Lab 05 — Security Headers Checker."""

from __future__ import annotations

import pytest
from contracts.errors import SsrfBlockedError
from contracts.schemas import HeaderStatus
from labs.lab05_headers_checker.checker import SecurityHeadersChecker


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
