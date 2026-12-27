"""Lab 05 — Security Headers Checker com proteção anti-SSRF fail-closed.

Invariantes fail-closed:
- Validação estrita de URL e esquema (apenas http/https, sem credenciais embutidas).
- Proteção anti-SSRF padrão: bloqueia loopback, link-local/metadata, RFC1918, CGNAT,
  multicast, endereços não especificados (0.0.0.0/8, ::/128) e IPv4-mapped IPv6
  (::ffff:0:0/96 com desempacotamento de ipv4_mapped), salvo quando o host/IP estiver
  em allowlist explícita de teste controlado.
- Política fail-closed de redirecionamentos HTTP 3xx: max_redirects=0 (nunca segue
  redirecionamentos automaticamente).
- Relatório determinístico por cabeçalho ausente ou inseguro.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.request
from collections.abc import Callable, Mapping
from urllib.parse import urlparse

from contracts.errors import SsrfBlockedError
from contracts.schemas import HeaderCheckResult, HeaderStatus, SecurityHeadersReport

MAX_REDIRECTS: int = 0

REQUIRED_SECURITY_HEADERS: tuple[str, ...] = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
)

_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

HttpFetcher = Callable[[str, float], tuple[int, Mapping[str, str]]]
HostResolver = Callable[[str], list[str]]


def _is_blocked_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Verifica se o IP (ou seu ipv4_mapped) pertence a alguma faixa bloqueada em O(m)/O(1)."""
    candidates: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates = (ip_obj.ipv4_mapped, ip_obj)
    else:
        candidates = (ip_obj,)

    for candidate in candidates:
        for blocked_net in _BLOCKED_NETWORKS:
            if candidate in blocked_net:
                return blocked_net
    return None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Bloqueia qualquer redirecionamento HTTP 3xx de forma fail-closed (max_redirects=0)."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: Mapping[str, str],
        newurl: str,
    ) -> None:
        if hasattr(fp, "close"):
            fp.close()
        raise SsrfBlockedError(
            f"Redirecionamento HTTP {code} bloqueado pela política anti-SSRF "
            f"(max_redirects={MAX_REDIRECTS}): '{newurl}'."
        )

    def http_error_302(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: Mapping[str, str],
    ) -> object:
        if hasattr(fp, "close"):
            fp.close()
        location = headers.get("Location") or headers.get("location") or "<ausente>"
        raise SsrfBlockedError(
            f"Redirecionamento HTTP {code} bloqueado pela política anti-SSRF "
            f"(max_redirects={MAX_REDIRECTS}): '{location}'."
        )

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def _default_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def _default_fetcher(url: str, timeout: float) -> tuple[int, Mapping[str, str]]:
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "ArkheSecLab05/1.0"})
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310
        headers = {k: v for k, v in resp.headers.items()}
        return int(resp.status), headers


def _evaluate_header(name: str, value: str | None) -> HeaderCheckResult:
    if value is None or not value.strip():
        return HeaderCheckResult(
            header_name=name,
            status=HeaderStatus.MISSING,
            observed_value=None,
            recommendation=f"Configurar o cabeçalho obrigatório '{name}' na resposta HTTP.",
        )

    cleaned = value.strip()
    lower = cleaned.lower()

    if name == "Content-Security-Policy":
        if "default-src" not in lower or "'unsafe-inline'" in lower or "'unsafe-eval'" in lower:
            return HeaderCheckResult(
                header_name=name,
                status=HeaderStatus.PRESENT_INSECURE,
                observed_value=cleaned,
                recommendation="Definir 'default-src' restritivo sem 'unsafe-inline' ou 'unsafe-eval'.",
            )
    elif name == "Strict-Transport-Security":
        if "max-age=" not in lower or "max-age=0" in lower:
            return HeaderCheckResult(
                header_name=name,
                status=HeaderStatus.PRESENT_INSECURE,
                observed_value=cleaned,
                recommendation="Usar 'max-age=31536000; includeSubDomains'.",
            )
    elif name == "X-Frame-Options":
        if lower not in {"deny", "sameorigin"}:
            return HeaderCheckResult(
                header_name=name,
                status=HeaderStatus.PRESENT_INSECURE,
                observed_value=cleaned,
                recommendation="Definir X-Frame-Options como 'DENY' ou 'SAMEORIGIN'.",
            )
    elif name == "X-Content-Type-Options":
        if lower != "nosniff":
            return HeaderCheckResult(
                header_name=name,
                status=HeaderStatus.PRESENT_INSECURE,
                observed_value=cleaned,
                recommendation="Definir X-Content-Type-Options exatamente como 'nosniff'.",
            )
    elif name == "Referrer-Policy":
        safe_policies = {
            "no-referrer",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "same-origin",
        }
        if lower not in safe_policies:
            return HeaderCheckResult(
                header_name=name,
                status=HeaderStatus.PRESENT_INSECURE,
                observed_value=cleaned,
                recommendation="Usar política restritiva como 'strict-origin-when-cross-origin' ou 'no-referrer'.",
            )

    return HeaderCheckResult(
        header_name=name,
        status=HeaderStatus.PRESENT_SECURE,
        observed_value=cleaned,
        recommendation="Configuração adequada.",
    )


class SecurityHeadersChecker:
    """Inspeciona cabeçalhos HTTP de segurança com proteção anti-SSRF fail-closed."""

    def __init__(
        self,
        *,
        allowlist_hosts: frozenset[str] = frozenset(),
        timeout_seconds: float = 5.0,
        fetcher: HttpFetcher | None = None,
        resolver: HostResolver | None = None,
    ) -> None:
        self._allowlist = frozenset(h.strip().lower() for h in allowlist_hosts if h.strip())
        self._timeout = timeout_seconds
        self._fetcher = fetcher or _default_fetcher
        self._resolver = resolver or _default_resolver

    def validate_url(self, url: str) -> str:
        parsed = urlparse(url.strip())
        if parsed.scheme not in {"http", "https"}:
            raise SsrfBlockedError(
                f"Esquema de URL proibido (apenas http/https): '{parsed.scheme}'"
            )
        if not parsed.hostname:
            raise SsrfBlockedError("URL sem hostname válido (fail-closed).")
        if parsed.username or parsed.password:
            raise SsrfBlockedError("Credenciais embutidas na URL são proibidas (fail-closed).")

        hostname = parsed.hostname.lower()
        if hostname in self._allowlist:
            return url.strip()

        if hostname in {"localhost", "localhost.localdomain"}:
            raise SsrfBlockedError(
                f"Destino loopback bloqueado pela política anti-SSRF: '{hostname}'"
            )

        ip_strings: list[str]
        try:
            ipaddress.ip_address(hostname)
            ip_strings = [hostname]
        except ValueError:
            try:
                ip_strings = self._resolver(hostname)
            except OSError as exc:
                raise SsrfBlockedError(
                    f"Falha ao resolver hostname '{hostname}' (fail-closed): {exc}"
                ) from exc

        if not ip_strings:
            raise SsrfBlockedError(f"Hostname '{hostname}' não resolveu nenhum IP (fail-closed).")

        for ip_str in ip_strings:
            ip_obj = ipaddress.ip_address(ip_str)
            blocked_net = _is_blocked_ip(ip_obj)
            if blocked_net is not None:
                raise SsrfBlockedError(
                    f"Destino '{hostname}' ({ip_str}) bloqueado pela política anti-SSRF "
                    f"(faixa {blocked_net})."
                )
        return url.strip()

    def evaluate_headers(
        self, target_url: str, http_status: int, headers: Mapping[str, str]
    ) -> SecurityHeadersReport:
        normalized = {k.lower(): v for k, v in headers.items()}
        results = tuple(
            _evaluate_header(name, normalized.get(name.lower()))
            for name in REQUIRED_SECURITY_HEADERS
        )
        secure_count = sum(1 for r in results if r.status == HeaderStatus.PRESENT_SECURE)
        score = int(round((secure_count / len(REQUIRED_SECURITY_HEADERS)) * 100))
        return SecurityHeadersReport(
            target_url=target_url,
            http_status=http_status,
            results=results,
            score=score,
        )

    def inspect_url(self, url: str) -> SecurityHeadersReport:
        safe_url = self.validate_url(url)
        status_code, headers = self._fetcher(safe_url, self._timeout)
        return self.evaluate_headers(safe_url, status_code, headers)
