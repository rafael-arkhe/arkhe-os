"""Lab 05 — Security Headers Checker com proteção anti-SSRF fail-closed.

Invariantes fail-closed:
- Validação estrita de URL e esquema (apenas http/https, sem credenciais embutidas).
- Proteção anti-SSRF padrão: bloqueia loopback, link-local/metadata, RFC1918, CGNAT,
  multicast, endereços não especificados (0.0.0.0/8, ::/128) e IPv4-mapped IPv6
  (::ffff:0:0/96 com desempacotamento de ipv4_mapped), salvo quando o host/IP estiver
  em allowlist explícita de teste controlado.
- Política fail-closed de redirecionamentos HTTP 3xx: max_redirects=0 por padrão
  (nunca segue redirecionamentos automaticamente; se max_redirects > 0, revalida
  cada salto com nova fixação de IP).
- Conector http.client com IP fixado (IP-pinned) para eliminar DNS rebinding (TOCTOU).
- Relatório determinístico por cabeçalho ausente ou inseguro.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable, Mapping
from urllib.parse import urljoin, urlparse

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
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("ff00::/8"),
)

_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

HttpFetcher = Callable[[str, float], tuple[int, Mapping[str, str]]]
HostResolver = Callable[[str], list[str]]


def _default_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def _strip_zone_id(ip_str: str) -> str:
    return ip_str.split("%", 1)[0]


def _validate_ip(hostname: str, ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    raw_ip = _strip_zone_id(ip_str)
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise SsrfBlockedError(
            f"Endereço IP inválido '{ip_str}' para destino '{hostname}' (fail-closed)."
        ) from exc

    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            candidates.extend(ip_obj.teredo)

    for candidate in candidates:
        for blocked_net in _BLOCKED_NETWORKS:
            if candidate in blocked_net:
                raise SsrfBlockedError(
                    f"Destino '{hostname}' ({ip_str}) bloqueado pela política anti-SSRF "
                    f"(faixa {blocked_net})."
                )
        if not candidate.is_global:
            raise SsrfBlockedError(
                f"Destino '{hostname}' ({ip_str}) bloqueado pela política anti-SSRF "
                "(endereço não global)."
            )

    return ip_obj


def _validate_and_resolve_url(
    url: str,
    *,
    allowlist: frozenset[str],
    resolver: HostResolver,
) -> tuple[str, str]:
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise SsrfBlockedError(f"Esquema de URL proibido (apenas http/https): '{parsed.scheme}'")
    if not parsed.hostname:
        raise SsrfBlockedError("URL sem hostname válido (fail-closed).")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("Credenciais embutidas na URL são proibidas (fail-closed).")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise SsrfBlockedError(f"Porta inválida na URL (fail-closed): {exc}") from exc

    hostname = parsed.hostname.lower()
    normalized_host = hostname.rstrip(".")

    if hostname in allowlist or normalized_host in allowlist:
        raw_host = _strip_zone_id(hostname)
        try:
            ipaddress.ip_address(raw_host)
            return cleaned, raw_host
        except ValueError:
            try:
                resolved = resolver(hostname)
            except OSError as exc:
                raise SsrfBlockedError(
                    f"Falha ao resolver hostname '{hostname}' (fail-closed): {exc}"
                ) from exc
            if not resolved:
                raise SsrfBlockedError(
                    f"Hostname '{hostname}' não resolveu nenhum IP (fail-closed)."
                )
            return cleaned, _strip_zone_id(resolved[0])

    if normalized_host in {"localhost", "localhost.localdomain"}:
        raise SsrfBlockedError(f"Destino loopback bloqueado pela política anti-SSRF: '{hostname}'")

    ip_strings: list[str]
    raw_host = _strip_zone_id(hostname)
    try:
        ipaddress.ip_address(raw_host)
        ip_strings = [raw_host]
    except ValueError:
        try:
            ip_strings = resolver(hostname)
        except OSError as exc:
            raise SsrfBlockedError(
                f"Falha ao resolver hostname '{hostname}' (fail-closed): {exc}"
            ) from exc

    if not ip_strings:
        raise SsrfBlockedError(f"Hostname '{hostname}' não resolveu nenhum IP (fail-closed).")

    validated_ips = [str(_validate_ip(hostname, ip_str)) for ip_str in ip_strings]
    return cleaned, validated_ips[0]


def _connect_pinned_socket(pinned_ip: str, port: int, timeout: float | None) -> socket.socket:
    ip_obj = ipaddress.ip_address(_strip_zone_id(pinned_ip))
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((str(ip_obj), port))
        return sock
    except BaseException:
        sock.close()
        raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Conector HTTP com IP fixado para eliminar TOCTOU/DNS rebinding."""

    def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = _connect_pinned_socket(self._pinned_ip, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Conector HTTPS com IP fixado preservando SNI (server_hostname) e validação TLS."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float,
        context: ssl.SSLContext | None = None,
    ) -> None:
        ssl_context = context if context is not None else ssl.create_default_context()
        super().__init__(host=host, port=port, timeout=timeout, context=ssl_context)
        self._ssl_context = ssl_context
        self._pinned_ip = pinned_ip
        self._server_hostname = host

    def connect(self) -> None:
        raw_sock = _connect_pinned_socket(self._pinned_ip, self.port, self.timeout)
        try:
            self.sock = self._ssl_context.wrap_socket(
                raw_sock, server_hostname=self._server_hostname
            )
        except BaseException:
            raw_sock.close()
            raise


def _format_host_header(scheme: str, hostname: str, port: int | None) -> str:
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{host_part}:{port}"
    return host_part


def _default_fetcher(
    url: str,
    timeout: float,
    *,
    allowlist_hosts: frozenset[str] = frozenset(),
    resolver: HostResolver | None = None,
    max_redirects: int = MAX_REDIRECTS,
) -> tuple[int, Mapping[str, str]]:
    active_resolver = resolver or _default_resolver
    current_url = url.strip()

    for hop in range(max_redirects + 1):
        safe_url, pinned_ip = _validate_and_resolve_url(
            current_url,
            allowlist=allowlist_hosts,
            resolver=active_resolver,
        )
        parsed = urlparse(safe_url)
        scheme = parsed.scheme
        hostname = parsed.hostname
        if not hostname:
            raise SsrfBlockedError("URL sem hostname válido (fail-closed).")
        port = parsed.port or (443 if scheme == "https" else 80)
        request_target = parsed.path or "/"
        if parsed.query:
            request_target = f"{request_target}?{parsed.query}"
        host_header = _format_host_header(scheme, hostname, parsed.port)

        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(
                hostname,
                port,
                pinned_ip=pinned_ip,
                timeout=timeout,
            )
        else:
            conn = _PinnedHTTPConnection(
                hostname,
                port,
                pinned_ip=pinned_ip,
                timeout=timeout,
            )

        try:
            conn.request(
                "GET",
                request_target,
                headers={
                    "Host": host_header,
                    "User-Agent": "ArkheSecLab05/1.0",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status = int(resp.status)
            headers = {k: v for k, v in resp.getheaders()}
        finally:
            conn.close()

        if status in _REDIRECT_STATUSES:
            location = next(
                (v for k, v in headers.items() if k.lower() == "location"),
                None,
            )
            if hop >= max_redirects:
                raise SsrfBlockedError(
                    f"Redirecionamento HTTP {status} bloqueado pela política anti-SSRF "
                    f"(max_redirects={max_redirects}): '{location or '<ausente>'}'."
                )
            if location:
                current_url = urljoin(safe_url, location.strip())
                continue
            raise SsrfBlockedError(
                f"Redirecionamento HTTP {status} sem cabeçalho Location (fail-closed)."
            )

        return status, headers

    raise SsrfBlockedError(
        f"Limite máximo de redirecionamentos ({max_redirects}) excedido (fail-closed)."
    )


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
        self._custom_fetcher = fetcher
        self._fetcher = fetcher or _default_fetcher
        self._resolver = resolver or _default_resolver

    def validate_url(self, url: str) -> str:
        safe_url, _ = _validate_and_resolve_url(
            url,
            allowlist=self._allowlist,
            resolver=self._resolver,
        )
        return safe_url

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
        if self._custom_fetcher is not None:
            safe_url = self.validate_url(url)
            status_code, headers = self._custom_fetcher(safe_url, self._timeout)
            return self.evaluate_headers(safe_url, status_code, headers)

        status_code, headers = _default_fetcher(
            url,
            self._timeout,
            allowlist_hosts=self._allowlist,
            resolver=self._resolver,
        )
        return self.evaluate_headers(url.strip(), status_code, headers)
