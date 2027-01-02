"""Suíte consumidora fail-closed para ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.

Valida programaticamente a especificação normativa
`docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md` (loop canônico
`DF6bLBQPcZw` — ARKHE-LINUX) e fornece um validador executável em memória
(`validate_inventory_payload`) que verifica payloads de inventário de rede do host
em modo estritamente fechado (fail-closed), rejeitando amostras incompletas,
campos desconhecidos/ambíguos, captura simulada declarada como real, vazamento de
dados sensíveis e violações das travas de pré-requisito da política de egress.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_CLI_PATH = REPO_ROOT / "tools/scripts/verify_arkhe_linux_contracts.py"


def _load_arkhe_linux_verifier_module() -> Any:
    """Importa dinamicamente o SSOT `tools/scripts/verify_arkhe_linux_contracts.py`."""
    existing = sys.modules.get("verify_arkhe_linux_contracts")
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location("verify_arkhe_linux_contracts", VERIFIER_CLI_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"FAIL_CLOSED: não foi possível carregar {VERIFIER_CLI_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_arkhe_linux_contracts"] = module
    spec.loader.exec_module(module)
    return module


_ARKHE_LINUX_VERIFIER = _load_arkhe_linux_verifier_module()
_is_valid_sha256_hex = _ARKHE_LINUX_VERIFIER._is_valid_sha256_hex
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md")
INVENTORY_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json"
)

SIBLING_DNS_CONTRACTS: tuple[tuple[str, str], ...] = (
    (
        "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md",
    ),
    (
        "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md",
    ),
    (
        "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md",
    ),
)

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "HOST_NETWORK_INVENTORY=SPECIFIED_DRAFT",
    "RUNTIME_CAPTURE=NOT_PERFORMED",
    "EGRESS_ENFORCEMENT=NOT_PERFORMED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_TOKENS: tuple[str, ...] = (
    "HOST_NETWORK_INVENTORY=CAPTURED",
    "HOST_NETWORK_INVENTORY=FROZEN",
    "HOST_NETWORK_INVENTORY=APPROVED",
    "RUNTIME_CAPTURE=PERFORMED",
    "RUNTIME_CAPTURE=COMPLETED",
    "EGRESS_ENFORCEMENT=PERFORMED",
    "EGRESS_ENFORCEMENT=ENABLED",
    "EGRESS_ENFORCEMENT=ACTIVE",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "TESTS=PASS",
    "TESTS=PASSED",
)

REQUIRED_SECTION_HEADINGS: tuple[str, ...] = (
    "## 0. Propósito, Fronteiras, Separação Epistêmica e Referências Cruzadas",
    "## 1. Vínculo Explícito de Pré-Requisito para a Política de Egress",
    "## 2. Invariantes Normativos (`DNS-HNI-I01..DNS-HNI-I14`)",
    "## 3. Modelo de Ameaças (`DNS-HNI-TM-01..DNS-HNI-TM-12`)",
    "## 4. Schema Normativo de Inventário de Rede do Host (`ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA` v`0.1`)",
    "### 4.1 Categoria 1 — Interfaces Físicas e Virtuais (`interfaces`)",
    "### 4.2 Categoria 2 — Clientes DHCP (`dhcp_clients`)",
    "### 4.3 Categoria 3 — VPNs (`vpns`)",
    "### 4.4 Categoria 4 — Proxies (`proxies`)",
    "### 4.5 Categoria 5 — Namespaces e Containers (`namespaces_containers`)",
    "### 4.6 Categoria 6 — Listeners Locais (`local_listeners`)",
    "### 4.7 Template Estruturado JSON (`host-network-inventory.json v0.1`)",
    "## 5. Integridade, Redação/Minimização de Dados Sensíveis e Evidência de Captura Futura",
    "## 6. Regras *Fail-Closed* do Validador em Memória",
    "## 7. Critérios de Aceitação (`DNS-HNI-AT-001..016`) e Casos Negativos (`DNS-HNI-NT-001..010`)",
    "## 8. Bloqueios Abertos (`DNS-HNI-B01..DNS-HNI-B12`)",
    "## 9. Estado Final Normativo (Travas Obrigatórias)",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"DNS-HNI-I{i:02d}" for i in range(1, 15))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"DNS-HNI-TM-{i:02d}" for i in range(1, 13))
REQUIRED_ACCEPTANCE_TESTS: tuple[str, ...] = tuple(f"DNS-HNI-AT-{i:03d}" for i in range(1, 17))
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"DNS-HNI-NT-{i:03d}" for i in range(1, 11))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"DNS-HNI-B{i:02d}" for i in range(1, 13))

REQUIRED_SCHEMA_CATEGORIES: tuple[str, ...] = (
    "interfaces",
    "dhcp_clients",
    "vpns",
    "proxies",
    "namespaces_containers",
    "local_listeners",
)

REQUIRED_INTEGRITY_FIELDS: tuple[str, ...] = (
    "capture_id",
    "host_profile_hash",
    "captured_at_utc",
    "collector_mode",
    "collector_version",
    "schema_version",
    "payload_sha256",
    "redaction_applied",
    "capture_origin",
)

REQUIRED_EGRESS_GATE_LINES: tuple[str, ...] = (
    "PREREQUISITE_FOR=ARKHE-LINUX-DNS-EGRESS-POLICY",
    "EGRESS_POLICY_AUTHORIZATION=BLOCKED_UNTIL_INVENTORY_VERIFIED",
    "RUNTIME_CAPTURE_REQUIRED_BEFORE_EGRESS=TRUE",
    "SIMULATED_CAPTURE_ELIGIBLE_FOR_EGRESS=FALSE",
    "UNKNOWN_TOPOLOGY_ACTION=FAIL_CLOSED_DENY_EGRESS_PROMOTION",
)

REQUIRED_DOMAIN_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
    "DF6bLBQPcZw",
    "rafael-arkhe/arkhe-os",
    "systemd-networkd",
    "NetworkManager",
    "dhclient",
    "dhcpcd",
    "WireGuard",
    "OpenVPN",
    "IPsec",
    "Tailscale",
    "split-tunnel",
    "full-tunnel",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SOCKS5",
    "netns",
    "Docker",
    "Podman",
    "containerd",
    "Kubernetes",
    "127.0.0.53",
    "127.0.0.1",
    "0.0.0.0",
    "5353",
    "853",
    "443",
    "PID_NOT_AUTHORITY_PROOF",
    "EGRESS_POLICY_READY",
    "EGRESS_POLICY_BLOCKED",
)

FORBIDDEN_PT_PT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pt-PT:fich" + "eiro", re.compile(r"\bfich" + r"eiros?\b", re.IGNORECASE)),
    ("pt-PT:reg" + "isto", re.compile(r"\breg" + r"istos?\b", re.IGNORECASE)),
    ("pt-PT:artef" + "acto", re.compile(r"\bartef" + r"actos?\b", re.IGNORECASE)),
    ("pt-PT:contr" + "olo", re.compile(r"\bcontr" + r"olos?\b", re.IGNORECASE)),
    ("pt-PT:utiliz" + "ador", re.compile(r"\butiliz" + r"adores?\b", re.IGNORECASE)),
    ("pt-PT:sec" + "ção", re.compile(r"\bsec" + r"ç(ão|ões)\b", re.IGNORECASE)),
    ("pt-PT:por_omis" + "são", re.compile(r"\bpor omis" + r"são\b", re.IGNORECASE)),
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
RAW_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
RAW_CREDENTIAL_URL_RE = re.compile(r"://[^/\s@]+:[^/\s@]+@")
RAW_FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|dev|gov|edu|mil|br|uk|de|fr|jp|internal|corp|local|lan|home|arpa|cloud|ai)\b",
    re.IGNORECASE,
)

# Vocabulários fechados do schema em memória
TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_id",
        "schema_version",
        "contract_id",
        "egress_prerequisite_for",
        "capture",
        "interfaces",
        "dhcp_clients",
        "vpns",
        "proxies",
        "namespaces_containers",
        "local_listeners",
        "open_blockers",
        "egress_readiness",
    }
)

CAPTURE_KEYS: frozenset[str] = frozenset(
    {
        "capture_id",
        "host_profile_hash",
        "captured_at_utc",
        "collector_mode",
        "collector_version",
        "schema_version",
        "payload_sha256",
        "redaction_applied",
        "capture_origin",
        "declared_as_real",
    }
)

INTERFACE_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "kind",
        "admin_state",
        "oper_state",
        "mtu",
        "trust_zone",
        "has_default_route",
        "mac_redacted",
    }
)
ALLOWED_INTERFACE_KINDS: frozenset[str] = frozenset(
    {"eth", "wlan", "bridge", "veth", "tun", "tap", "wireguard", "loopback"}
)
ALLOWED_ADMIN_STATES: frozenset[str] = frozenset({"UP", "DOWN"})
ALLOWED_OPER_STATES: frozenset[str] = frozenset({"UP", "DOWN", "UNKNOWN", "DORMANT"})
ALLOWED_TRUST_ZONES: frozenset[str] = frozenset(
    {
        "LOOPBACK",
        "LAN_TRUSTED",
        "WAN_UNTRUSTED",
        "VPN_TUNNEL",
        "CONTAINER_BRIDGE",
        "ISOLATED_TEST",
    }
)

DHCP_KEYS: frozenset[str] = frozenset(
    {
        "client",
        "active",
        "managed_interfaces",
        "dns_override_policy",
        "ntp_override_policy",
        "route_override_policy",
        "dhcp_dns_neutralized",
    }
)
ALLOWED_DHCP_CLIENTS: frozenset[str] = frozenset(
    {"systemd-networkd", "NetworkManager", "dhclient", "dhcpcd"}
)
ALLOWED_DNS_OVERRIDE_POLICIES: frozenset[str] = frozenset(
    {"IGNORE_DHCP_DNS", "ACCEPT_DHCP_DNS", "EXPLICIT_SPLIT_ONLY", "NOT_APPLICABLE"}
)
ALLOWED_NTP_OVERRIDE_POLICIES: frozenset[str] = frozenset(
    {"IGNORE_DHCP_NTP", "ACCEPT_DHCP_NTP", "NOT_APPLICABLE"}
)
ALLOWED_ROUTE_OVERRIDE_POLICIES: frozenset[str] = frozenset(
    {"EXPLICIT_ONLY", "ACCEPT_DEFAULT_ROUTE", "IGNORE_DHCP_ROUTES", "NOT_APPLICABLE"}
)

VPN_KEYS: frozenset[str] = frozenset(
    {
        "provider_kind",
        "interface_name",
        "active",
        "tunnel_mode",
        "split_dns_zones_hashed",
        "vpn_dns_bound_to_interface",
        "fallback_policy",
        "dns_leak_risk",
    }
)
ALLOWED_VPN_PROVIDERS: frozenset[str] = frozenset(
    {"WireGuard", "OpenVPN", "IPsec", "Tailscale", "OverlayOther"}
)
ALLOWED_VPN_MODES: frozenset[str] = frozenset({"split-tunnel", "full-tunnel"})
ALLOWED_VPN_FALLBACK: frozenset[str] = frozenset({"NONE", "PUBLIC_FALLBACK", "UNKNOWN"})
ALLOWED_RISK_LEVELS: frozenset[str] = frozenset({"MITIGATED", "HIGH", "UNKNOWN"})

PROXY_KEYS: frozenset[str] = frozenset(
    {
        "source",
        "protocol",
        "endpoint_redacted",
        "no_proxy_entries_redacted",
        "dns_resolution_side",
        "dns_leak_risk",
        "doh_bypass_risk",
    }
)
ALLOWED_PROXY_SOURCES: frozenset[str] = frozenset({"ENV_VAR", "SYSTEM_PROXY", "APP_MANAGED"})
ALLOWED_PROXY_PROTOCOLS: frozenset[str] = frozenset(
    {"SOCKS5", "SOCKS5H", "SOCKS4", "HTTP", "HTTPS"}
)
ALLOWED_DNS_RESOLUTION_SIDES: frozenset[str] = frozenset({"REMOTE_PROXY", "LOCAL_HOST", "UNKNOWN"})
ALLOWED_DOH_BYPASS_RISKS: frozenset[str] = frozenset({"NOT_ESTABLISHED", "MITIGATED", "HIGH"})

NS_CONTAINER_KEYS: frozenset[str] = frozenset(
    {
        "runtime",
        "namespace_id_redacted",
        "bridge_or_veth",
        "resolv_conf_mode",
        "egress_route_policy",
        "direct_dns_53_possible",
    }
)
ALLOWED_RUNTIMES: frozenset[str] = frozenset(
    {"netns", "Docker", "Podman", "containerd", "Kubernetes"}
)
ALLOWED_RESOLV_CONF_MODES: frozenset[str] = frozenset(
    {"HOST_STUB_BOUND", "RUNTIME_EMBEDDED_DNS", "CUSTOM_MOUNTED_EXTERNAL", "UNKNOWN"}
)
ALLOWED_EGRESS_ROUTE_POLICIES: frozenset[str] = frozenset(
    {"RESTRICTED_VIA_HOST_POLICY", "NAT_MASQUERADE_OPEN", "ISOLATED_NO_EGRESS", "UNKNOWN"}
)

LISTENER_KEYS: frozenset[str] = frozenset(
    {
        "protocol",
        "bind_address",
        "bind_scope",
        "port",
        "role",
        "expected_service",
        "expected_pid_diagnostic_only",
        "pid_authority_note",
    }
)
ALLOWED_LISTENER_PROTOCOLS: frozenset[str] = frozenset({"TCP", "UDP"})
ALLOWED_BIND_SCOPES: frozenset[str] = frozenset({"LOOPBACK_ONLY", "INTERFACE_SCOPED", "WILDCARD"})
ALLOWED_LISTENER_ROLES: frozenset[str] = frozenset(
    {
        "SYSTEMD_RESOLVED_STUB",
        "UNBOUND_RECURSIVE",
        "MDNS_RESPONDER",
        "LLMNR_RESPONDER",
        "DOH_ENDPOINT",
        "DOT_ENDPOINT",
        "HTTPS_APPLICATION",
        "OTHER_DNS",
    }
)
DNS_SENSITIVE_PORTS: frozenset[int] = frozenset({53, 853, 5335, 5353, 5355})
ALLOWED_CAPTURE_ORIGINS: frozenset[str] = frozenset({"SIMULATED", "REAL_RUNTIME"})
ALLOWED_COLLECTOR_MODES: frozenset[str] = frozenset({"READ_ONLY_RUNTIME", "READ_ONLY_NOT_EXECUTED"})
ALLOWED_EGRESS_READINESS: frozenset[str] = frozenset(
    {"EGRESS_POLICY_READY", "EGRESS_POLICY_BLOCKED"}
)


def _extract_marked_block(content: str, block_name: str) -> str:
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")
    return content[begin_idx + len(begin_marker) : end_idx]


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    block = _extract_marked_block(content, block_name)
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)

    if not rows:
        raise ValueError(f"tabela marcada {block_name} está vazia")
    return rows


def _extract_code_lines(block: str) -> list[str]:
    in_fence = False
    lines: list[str] = []
    for raw_line in block.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            lines.append(stripped)
    if not lines:
        raise ValueError("bloco de código marcado está vazio")
    return lines


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_inventory_contract(content: str) -> dict[str, Any]:
    """Valida integralmente ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1 em modo fail-closed.

    Retorna o template JSON parseado do bloco `DNS-HNI-SCHEMA-JSON`.
    """
    if not content.strip():
        raise ValueError("documento de inventário de rede do host vazio")

    for forbidden in FORBIDDEN_PREMATURE_TOKENS:
        if forbidden in content:
            raise ValueError(f"afirmação proibida de execução ou promoção detectada: {forbidden}")

    for lock in REQUIRED_MANDATORY_LOCKS:
        if lock not in content:
            raise ValueError(f"trava obrigatória ausente no documento: {lock}")

    for heading in REQUIRED_SECTION_HEADINGS:
        if heading not in content:
            raise ValueError(f"seção obrigatória ausente: {heading}")

    for token in REQUIRED_DOMAIN_TOKENS:
        if token not in content:
            raise ValueError(f"token normativo obrigatório ausente: {token}")

    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        raise ValueError(f"digest SHA-256 fabricado proibido detectado: {fabricated_hashes[0]}")

    for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
        if pattern.search(content):
            raise ValueError(f"termo pt-PT proibido detectado ({label})")

    # Referências cruzadas aos 3 contratos DNS irmãos
    xref_rows = _extract_marked_table_rows(content, "DNS-HNI-CROSS-REFERENCES")
    xref_pairs = [(_strip_ticks(row[1]), _strip_ticks(row[2])) for row in xref_rows]
    if xref_pairs != list(SIBLING_DNS_CONTRACTS):
        raise ValueError(
            f"tabela DNS-HNI-CROSS-REFERENCES divergente: esperado {list(SIBLING_DNS_CONTRACTS)}, "
            f"obtido {xref_pairs}"
        )

    # Portão de pré-requisito de egress
    gate_lines = _extract_code_lines(
        _extract_marked_block(content, "DNS-HNI-EGRESS-PREREQUISITE-GATE")
    )
    if gate_lines != list(REQUIRED_EGRESS_GATE_LINES):
        raise ValueError(f"bloco DNS-HNI-EGRESS-PREREQUISITE-GATE divergente: {gate_lines}")

    # Regra formal de prontidão EGRESS_POLICY_READY
    ready_lines = _extract_code_lines(_extract_marked_block(content, "DNS-HNI-EGRESS-READY-RULE"))
    ready_joined = "\n".join(ready_lines)
    for req_clause in (
        "EGRESS_POLICY_READY <=>",
        'CAPTURE_ORIGIN == "REAL_RUNTIME"',
        "DECLARED_AS_REAL == TRUE",
        "REDACTION_APPLIED == TRUE",
        "WILDCARD_DNS_LISTENER_COUNT == 0",
        "UNNEUTRALIZED_DHCP_DNS_COUNT == 0",
        "OPEN_BLOCKERS_COUNT == 0",
    ):
        if req_clause not in ready_joined:
            raise ValueError(
                f"cláusula obrigatória ausente em DNS-HNI-EGRESS-READY-RULE: {req_clause}"
            )

    # 14 invariantes DNS-HNI-I01..DNS-HNI-I14
    inv_rows = _extract_marked_table_rows(content, "DNS-HNI-INVARIANTS")
    inv_ids = [_strip_ticks(row[0]) for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        raise ValueError(
            f"tabela DNS-HNI-INVARIANTS divergente: esperado {list(REQUIRED_INVARIANTS)}, "
            f"obtido {inv_ids}"
        )

    # 12 ameaças DNS-HNI-TM-01..DNS-HNI-TM-12
    tm_rows = _extract_marked_table_rows(content, "DNS-HNI-THREAT-MODEL")
    tm_ids = [_strip_ticks(row[0]) for row in tm_rows]
    if tm_ids != list(REQUIRED_THREATS):
        raise ValueError(
            f"tabela DNS-HNI-THREAT-MODEL divergente: esperado {list(REQUIRED_THREATS)}, "
            f"obtido {tm_ids}"
        )

    # 6 categorias obrigatórias do schema
    cat_rows = _extract_marked_table_rows(content, "DNS-HNI-CATEGORIES")
    cat_keys = [_strip_ticks(row[1]) for row in cat_rows]
    if cat_keys != list(REQUIRED_SCHEMA_CATEGORIES):
        raise ValueError(
            f"tabela DNS-HNI-CATEGORIES divergente: esperado {list(REQUIRED_SCHEMA_CATEGORIES)}, "
            f"obtido {cat_keys}"
        )

    # 9 campos obrigatórios de integridade de captura
    int_rows = _extract_marked_table_rows(content, "DNS-HNI-INTEGRITY-FIELDS")
    int_fields = [_strip_ticks(row[1]) for row in int_rows]
    if int_fields != list(REQUIRED_INTEGRITY_FIELDS):
        raise ValueError(
            f"tabela DNS-HNI-INTEGRITY-FIELDS divergente: esperado "
            f"{list(REQUIRED_INTEGRITY_FIELDS)}, obtido {int_fields}"
        )

    # 16 critérios de aceitação (todos NOT_RUN)
    at_rows = _extract_marked_table_rows(content, "DNS-HNI-ACCEPTANCE-TESTS")
    at_ids = [_strip_ticks(row[0]) for row in at_rows]
    if at_ids != list(REQUIRED_ACCEPTANCE_TESTS):
        raise ValueError(f"tabela DNS-HNI-ACCEPTANCE-TESTS divergente: obtido {at_ids}")
    for row in at_rows:
        status = _strip_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(
                f"teste de aceitação {row[0]} deve permanecer NOT_RUN (obtido {status})"
            )

    # 10 casos negativos (todos NOT_RUN)
    nt_rows = _extract_marked_table_rows(content, "DNS-HNI-NEGATIVE-TESTS")
    nt_ids = [_strip_ticks(row[0]) for row in nt_rows]
    if nt_ids != list(REQUIRED_NEGATIVE_TESTS):
        raise ValueError(f"tabela DNS-HNI-NEGATIVE-TESTS divergente: obtido {nt_ids}")
    for row in nt_rows:
        status = _strip_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(f"caso negativo {row[0]} deve permanecer NOT_RUN (obtido {status})")

    # 12 bloqueios abertos (todos OPEN)
    blocker_rows = _extract_marked_table_rows(content, "DNS-HNI-BLOCKERS")
    blocker_ids = [_strip_ticks(row[0]) for row in blocker_rows]
    if blocker_ids != list(REQUIRED_BLOCKERS):
        raise ValueError(f"tabela DNS-HNI-BLOCKERS divergente: obtido {blocker_ids}")
    for row in blocker_rows:
        status = _strip_ticks(row[-1])
        if status != "OPEN":
            raise ValueError(f"bloqueio {row[0]} deve permanecer OPEN (obtido {status})")

    # Travas finais obrigatórias
    final_lines = _extract_code_lines(_extract_marked_block(content, "DNS-HNI-FINAL-STATE"))
    if final_lines != list(REQUIRED_MANDATORY_LOCKS):
        raise ValueError(
            f"bloco DNS-HNI-FINAL-STATE divergente: esperado {list(REQUIRED_MANDATORY_LOCKS)}, "
            f"obtido {final_lines}"
        )

    # Template JSON válido no bloco DNS-HNI-SCHEMA-JSON
    schema_json_text = "\n".join(
        _extract_code_lines(_extract_marked_block(content, "DNS-HNI-SCHEMA-JSON"))
    )
    template = json.loads(schema_json_text)
    if not isinstance(template, dict):
        raise ValueError("template JSON em DNS-HNI-SCHEMA-JSON deve ser um objeto")
    return template


def _check_exact_keys(obj: dict[str, Any], expected: frozenset[str], context: str) -> None:
    keys = set(obj.keys())
    missing = sorted(expected - keys)
    if missing:
        raise ValueError(f"campos obrigatórios ausentes em {context}: {missing}")
    unknown = sorted(keys - expected)
    if unknown:
        raise ValueError(f"campos desconhecidos ou ambíguos em {context}: {unknown}")


def _scan_sensitive_leaks(obj: Any, path: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(obj, str):
        if RAW_CREDENTIAL_URL_RE.search(obj):
            findings.append(f"{path}: credencial em claro em URL")
        if RAW_MAC_RE.search(obj):
            findings.append(f"{path}: endereço MAC físico cru detectado")
        for match in RAW_FQDN_RE.finditer(obj):
            findings.append(f"{path}: FQDN cru detectado ({match.group(0)})")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            findings.extend(_scan_sensitive_leaks(value, f"{path}.{key}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_sensitive_leaks(item, f"{path}[{idx}]"))
    return findings


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"campo textual obrigatório ausente ou vazio: {field_name}")
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"campo booleano inválido: {field_name}")
    return value


def _require_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise ValueError(f"lista de strings inválida em {field_name}")
    return value


def validate_inventory_payload(payload: dict[str, Any]) -> str:
    """Validador fail-closed em memória para payloads de inventário de rede do host.

    Retorna o estado validado de prontidão para egress (`EGRESS_POLICY_READY` ou
    `EGRESS_POLICY_BLOCKED`) ou lança `ValueError` diante de qualquer violação de
    schema, campos desconhecidos, captura simulada declarada como real, vazamento
    de dados sensíveis ou quebra das travas de pré-requisito de egress.
    """
    if not isinstance(payload, dict):
        raise ValueError("payload de inventário deve ser um objeto JSON")

    _check_exact_keys(payload, TOP_LEVEL_KEYS, "raiz")

    if payload["schema_id"] != "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA":
        raise ValueError(f"schema_id inválido: {payload['schema_id']!r}")
    if payload["schema_version"] != "0.1":
        raise ValueError(f"schema_version inválido: {payload['schema_version']!r}")
    if payload["contract_id"] != "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1":
        raise ValueError(f"contract_id inválido: {payload['contract_id']!r}")
    if payload["egress_prerequisite_for"] != "ARKHE-LINUX-DNS-EGRESS-POLICY":
        raise ValueError(
            f"vínculo de pré-requisito de egress inválido: {payload['egress_prerequisite_for']!r}"
        )

    declared_readiness = payload["egress_readiness"]
    if declared_readiness not in ALLOWED_EGRESS_READINESS:
        raise ValueError(f"egress_readiness desconhecido: {declared_readiness!r}")

    # 1. Validação do envelope capture e anti-fraude epistêmica
    capture = payload["capture"]
    if not isinstance(capture, dict):
        raise ValueError("bloco capture deve ser um objeto")
    _check_exact_keys(capture, CAPTURE_KEYS, "capture")

    _require_non_empty_str(capture["capture_id"], "capture.capture_id")
    host_profile_hash = _require_non_empty_str(
        capture["host_profile_hash"], "capture.host_profile_hash"
    )
    _require_non_empty_str(capture["captured_at_utc"], "capture.captured_at_utc")
    collector_mode = capture["collector_mode"]
    if collector_mode not in ALLOWED_COLLECTOR_MODES:
        raise ValueError(f"capture.collector_mode inválido: {collector_mode!r}")
    _require_non_empty_str(capture["collector_version"], "capture.collector_version")
    if capture["schema_version"] != "0.1":
        raise ValueError("capture.schema_version deve ser '0.1'")
    payload_sha256 = _require_non_empty_str(capture["payload_sha256"], "capture.payload_sha256")
    redaction_applied = _require_bool(capture["redaction_applied"], "capture.redaction_applied")
    if not redaction_applied:
        raise ValueError("redaction_applied deve ser true (fail-closed)")

    capture_origin = capture["capture_origin"]
    if capture_origin not in ALLOWED_CAPTURE_ORIGINS:
        raise ValueError(f"capture.capture_origin inválido: {capture_origin!r}")
    declared_as_real = _require_bool(capture["declared_as_real"], "capture.declared_as_real")

    if capture_origin == "SIMULATED":
        if declared_as_real:
            raise ValueError(
                "captura simulada declarada como real é proibida (capture_origin=SIMULATED)"
            )
        if collector_mode == "READ_ONLY_RUNTIME":
            raise ValueError("captura simulada não pode declarar collector_mode=READ_ONLY_RUNTIME")
        if declared_readiness == "EGRESS_POLICY_READY":
            raise ValueError(
                "captura simulada não pode satisfazer pré-requisito EGRESS_POLICY_READY"
            )
    else:  # REAL_RUNTIME
        if not declared_as_real:
            raise ValueError("capture_origin=REAL_RUNTIME exige declared_as_real=true")
        if collector_mode != "READ_ONLY_RUNTIME":
            raise ValueError("capture_origin=REAL_RUNTIME exige collector_mode=READ_ONLY_RUNTIME")
        if not _is_valid_sha256_hex(host_profile_hash):
            raise ValueError(
                "capture.host_profile_hash deve ser SHA-256 hex (64 chars) em REAL_RUNTIME"
            )
        if not _is_valid_sha256_hex(payload_sha256):
            raise ValueError(
                "capture.payload_sha256 deve ser SHA-256 hex (64 chars) em REAL_RUNTIME"
            )

    # Scanner global de vazamento de FQDNs crus, credenciais e MACs físicos crus
    leaks = _scan_sensitive_leaks(payload)
    if leaks:
        raise ValueError(f"vazamento de dado sensível não redigido detectado: {leaks[0]}")

    egress_violations: list[str] = []

    # 2. Interfaces físicas e virtuais
    interfaces = payload["interfaces"]
    if not isinstance(interfaces, list) or not interfaces:
        raise ValueError("categoria interfaces deve ser uma lista não vazia")
    for idx, iface in enumerate(interfaces):
        ctx = f"interfaces[{idx}]"
        if not isinstance(iface, dict):
            raise ValueError(f"{ctx} deve ser um objeto")
        _check_exact_keys(iface, INTERFACE_KEYS, ctx)
        _require_non_empty_str(iface["name"], f"{ctx}.name")
        if iface["kind"] not in ALLOWED_INTERFACE_KINDS:
            raise ValueError(f"{ctx}.kind inválido: {iface['kind']!r}")
        if iface["admin_state"] not in ALLOWED_ADMIN_STATES:
            raise ValueError(f"{ctx}.admin_state inválido: {iface['admin_state']!r}")
        if iface["oper_state"] not in ALLOWED_OPER_STATES:
            raise ValueError(f"{ctx}.oper_state inválido: {iface['oper_state']!r}")
        mtu = iface["mtu"]
        if isinstance(mtu, bool) or not isinstance(mtu, int) or not (68 <= mtu <= 65536):
            raise ValueError(f"{ctx}.mtu inválido: {mtu!r}")
        if iface["trust_zone"] not in ALLOWED_TRUST_ZONES:
            raise ValueError(f"{ctx}.trust_zone inválido: {iface['trust_zone']!r}")
        _require_bool(iface["has_default_route"], f"{ctx}.has_default_route")
        _require_non_empty_str(iface["mac_redacted"], f"{ctx}.mac_redacted")

    # 3. Clientes DHCP
    dhcp_clients = payload["dhcp_clients"]
    if not isinstance(dhcp_clients, list):
        raise ValueError("categoria dhcp_clients deve ser uma lista")
    for idx, dhcp in enumerate(dhcp_clients):
        ctx = f"dhcp_clients[{idx}]"
        if not isinstance(dhcp, dict):
            raise ValueError(f"{ctx} deve ser um objeto")
        _check_exact_keys(dhcp, DHCP_KEYS, ctx)
        if dhcp["client"] not in ALLOWED_DHCP_CLIENTS:
            raise ValueError(f"{ctx}.client inválido: {dhcp['client']!r}")
        active = _require_bool(dhcp["active"], f"{ctx}.active")
        _require_str_list(dhcp["managed_interfaces"], f"{ctx}.managed_interfaces")
        dns_pol = dhcp["dns_override_policy"]
        if dns_pol not in ALLOWED_DNS_OVERRIDE_POLICIES:
            raise ValueError(f"{ctx}.dns_override_policy inválido: {dns_pol!r}")
        if dhcp["ntp_override_policy"] not in ALLOWED_NTP_OVERRIDE_POLICIES:
            raise ValueError(f"{ctx}.ntp_override_policy inválido")
        if dhcp["route_override_policy"] not in ALLOWED_ROUTE_OVERRIDE_POLICIES:
            raise ValueError(f"{ctx}.route_override_policy inválido")
        neutralized = _require_bool(dhcp["dhcp_dns_neutralized"], f"{ctx}.dhcp_dns_neutralized")
        if active and (not neutralized or dns_pol == "ACCEPT_DHCP_DNS"):
            egress_violations.append(f"{ctx}: override DNS via DHCP não neutralizado")

    # 4. VPNs
    vpns = payload["vpns"]
    if not isinstance(vpns, list):
        raise ValueError("categoria vpns deve ser uma lista")
    for idx, vpn in enumerate(vpns):
        ctx = f"vpns[{idx}]"
        if not isinstance(vpn, dict):
            raise ValueError(f"{ctx} deve ser um objeto")
        _check_exact_keys(vpn, VPN_KEYS, ctx)
        if vpn["provider_kind"] not in ALLOWED_VPN_PROVIDERS:
            raise ValueError(f"{ctx}.provider_kind inválido: {vpn['provider_kind']!r}")
        _require_non_empty_str(vpn["interface_name"], f"{ctx}.interface_name")
        active = _require_bool(vpn["active"], f"{ctx}.active")
        if vpn["tunnel_mode"] not in ALLOWED_VPN_MODES:
            raise ValueError(f"{ctx}.tunnel_mode inválido: {vpn['tunnel_mode']!r}")
        _require_str_list(vpn["split_dns_zones_hashed"], f"{ctx}.split_dns_zones_hashed")
        bound = _require_bool(
            vpn["vpn_dns_bound_to_interface"], f"{ctx}.vpn_dns_bound_to_interface"
        )
        fb_pol = vpn["fallback_policy"]
        if fb_pol not in ALLOWED_VPN_FALLBACK:
            raise ValueError(f"{ctx}.fallback_policy inválido: {fb_pol!r}")
        leak_risk = vpn["dns_leak_risk"]
        if leak_risk not in ALLOWED_RISK_LEVELS:
            raise ValueError(f"{ctx}.dns_leak_risk inválido: {leak_risk!r}")
        if active and (not bound or fb_pol != "NONE" or leak_risk != "MITIGATED"):
            egress_violations.append(f"{ctx}: risco de vazamento DNS ou fallback em VPN ativa")

    # 5. Proxies
    proxies = payload["proxies"]
    if not isinstance(proxies, list):
        raise ValueError("categoria proxies deve ser uma lista")
    for idx, proxy in enumerate(proxies):
        ctx = f"proxies[{idx}]"
        if not isinstance(proxy, dict):
            raise ValueError(f"{ctx} deve ser um objeto")
        _check_exact_keys(proxy, PROXY_KEYS, ctx)
        if proxy["source"] not in ALLOWED_PROXY_SOURCES:
            raise ValueError(f"{ctx}.source inválido: {proxy['source']!r}")
        if proxy["protocol"] not in ALLOWED_PROXY_PROTOCOLS:
            raise ValueError(f"{ctx}.protocol inválido: {proxy['protocol']!r}")
        _require_non_empty_str(proxy["endpoint_redacted"], f"{ctx}.endpoint_redacted")
        _require_str_list(proxy["no_proxy_entries_redacted"], f"{ctx}.no_proxy_entries_redacted")
        res_side = proxy["dns_resolution_side"]
        if res_side not in ALLOWED_DNS_RESOLUTION_SIDES:
            raise ValueError(f"{ctx}.dns_resolution_side inválido: {res_side!r}")
        leak_risk = proxy["dns_leak_risk"]
        if leak_risk not in ALLOWED_RISK_LEVELS:
            raise ValueError(f"{ctx}.dns_leak_risk inválido: {leak_risk!r}")
        if proxy["doh_bypass_risk"] not in ALLOWED_DOH_BYPASS_RISKS:
            raise ValueError(f"{ctx}.doh_bypass_risk inválido")
        if leak_risk != "MITIGATED" or res_side == "LOCAL_HOST":
            egress_violations.append(f"{ctx}: risco de DNS leak em proxy ({res_side}/{leak_risk})")

    # 6. Namespaces e containers
    ns_list = payload["namespaces_containers"]
    if not isinstance(ns_list, list):
        raise ValueError("categoria namespaces_containers deve ser uma lista")
    for idx, ns_item in enumerate(ns_list):
        ctx = f"namespaces_containers[{idx}]"
        if not isinstance(ns_item, dict):
            raise ValueError(f"{ctx} deve ser um objeto")
        _check_exact_keys(ns_item, NS_CONTAINER_KEYS, ctx)
        if ns_item["runtime"] not in ALLOWED_RUNTIMES:
            raise ValueError(f"{ctx}.runtime inválido: {ns_item['runtime']!r}")
        _require_non_empty_str(ns_item["namespace_id_redacted"], f"{ctx}.namespace_id_redacted")
        _require_str_list(ns_item["bridge_or_veth"], f"{ctx}.bridge_or_veth")
        rc_mode = ns_item["resolv_conf_mode"]
        if rc_mode not in ALLOWED_RESOLV_CONF_MODES:
            raise ValueError(f"{ctx}.resolv_conf_mode inválido: {rc_mode!r}")
        if ns_item["egress_route_policy"] not in ALLOWED_EGRESS_ROUTE_POLICIES:
            raise ValueError(f"{ctx}.egress_route_policy inválido")
        direct_53 = _require_bool(
            ns_item["direct_dns_53_possible"], f"{ctx}.direct_dns_53_possible"
        )
        if direct_53 or rc_mode in {"CUSTOM_MOUNTED_EXTERNAL", "UNKNOWN"}:
            egress_violations.append(
                f"{ctx}: container/netns com egresso DNS direto ou resolv.conf não contido"
            )

    # 7. Listeners locais
    listeners = payload["local_listeners"]
    if not isinstance(listeners, list) or not listeners:
        raise ValueError("categoria local_listeners deve ser uma lista não vazia")
    for idx, listener in enumerate(listeners):
        ctx = f"local_listeners[{idx}]"
        if not isinstance(listener, dict):
            raise ValueError(f"{ctx} deve ser um objeto")
        _check_exact_keys(listener, LISTENER_KEYS, ctx)
        if listener["protocol"] not in ALLOWED_LISTENER_PROTOCOLS:
            raise ValueError(f"{ctx}.protocol inválido: {listener['protocol']!r}")
        bind_addr = _require_non_empty_str(listener["bind_address"], f"{ctx}.bind_address")
        bind_scope = listener["bind_scope"]
        if bind_scope not in ALLOWED_BIND_SCOPES:
            raise ValueError(f"{ctx}.bind_scope inválido: {bind_scope!r}")
        port = listener["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError(f"{ctx}.port inválido: {port!r}")
        role = listener["role"]
        if role not in ALLOWED_LISTENER_ROLES:
            raise ValueError(f"{ctx}.role inválido: {role!r}")
        _require_non_empty_str(listener["expected_service"], f"{ctx}.expected_service")
        pid = listener["expected_pid_diagnostic_only"]
        if pid is not None and (isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0):
            raise ValueError(f"{ctx}.expected_pid_diagnostic_only inválido: {pid!r}")
        if listener["pid_authority_note"] != "PID_NOT_AUTHORITY_PROOF":
            raise ValueError(
                f"{ctx}.pid_authority_note deve ser 'PID_NOT_AUTHORITY_PROOF' (fail-closed)"
            )
        is_wildcard = bind_scope == "WILDCARD" or bind_addr in {"0.0.0.0", "::"}
        if is_wildcard and (port in DNS_SENSITIVE_PORTS or role != "HTTPS_APPLICATION"):
            egress_violations.append(
                f"{ctx}: listener DNS em wildcard proibido ({bind_addr}:{port})"
            )

    # 8. Bloqueios abertos e decisão final fail-closed
    open_blockers = _require_str_list(payload["open_blockers"], "open_blockers")
    if open_blockers:
        egress_violations.append(f"bloqueios abertos presentes: {open_blockers}")

    computed_ready = capture_origin == "REAL_RUNTIME" and not egress_violations
    if declared_readiness == "EGRESS_POLICY_READY" and not computed_ready:
        raise ValueError(
            "egress_readiness=EGRESS_POLICY_READY rejeitado fail-closed: "
            + "; ".join(egress_violations)
        )

    return "EGRESS_POLICY_READY" if computed_ready else "EGRESS_POLICY_BLOCKED"


def _build_valid_runtime_ready_payload() -> dict[str, Any]:
    """Constrói em memória um payload sintético representando captura real íntegra."""
    synthetic_digest = "a1b2c3d4" * 8
    return {
        "schema_id": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA",
        "schema_version": "0.1",
        "contract_id": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
        "egress_prerequisite_for": "ARKHE-LINUX-DNS-EGRESS-POLICY",
        "capture": {
            "capture_id": "mem-test-runtime-001",
            "host_profile_hash": synthetic_digest,
            "captured_at_utc": "2026-12-30T12:00:00Z",
            "collector_mode": "READ_ONLY_RUNTIME",
            "collector_version": "0.1.0",
            "schema_version": "0.1",
            "payload_sha256": synthetic_digest,
            "redaction_applied": True,
            "capture_origin": "REAL_RUNTIME",
            "declared_as_real": True,
        },
        "interfaces": [
            {
                "name": "lo",
                "kind": "loopback",
                "admin_state": "UP",
                "oper_state": "UP",
                "mtu": 65536,
                "trust_zone": "LOOPBACK",
                "has_default_route": False,
                "mac_redacted": "NONE",
            },
            {
                "name": "eth0",
                "kind": "eth",
                "admin_state": "UP",
                "oper_state": "UP",
                "mtu": 1500,
                "trust_zone": "WAN_UNTRUSTED",
                "has_default_route": True,
                "mac_redacted": "redacted:mac:01",
            },
            {
                "name": "wg0",
                "kind": "wireguard",
                "admin_state": "UP",
                "oper_state": "UP",
                "mtu": 1420,
                "trust_zone": "VPN_TUNNEL",
                "has_default_route": False,
                "mac_redacted": "NONE",
            },
        ],
        "dhcp_clients": [
            {
                "client": "systemd-networkd",
                "active": True,
                "managed_interfaces": ["eth0"],
                "dns_override_policy": "IGNORE_DHCP_DNS",
                "ntp_override_policy": "IGNORE_DHCP_NTP",
                "route_override_policy": "EXPLICIT_ONLY",
                "dhcp_dns_neutralized": True,
            }
        ],
        "vpns": [
            {
                "provider_kind": "WireGuard",
                "interface_name": "wg0",
                "active": True,
                "tunnel_mode": "split-tunnel",
                "split_dns_zones_hashed": ["zone_hash:corp01"],
                "vpn_dns_bound_to_interface": True,
                "fallback_policy": "NONE",
                "dns_leak_risk": "MITIGATED",
            }
        ],
        "proxies": [
            {
                "source": "ENV_VAR",
                "protocol": "SOCKS5H",
                "endpoint_redacted": "proxy_ref:egress01:1080",
                "no_proxy_entries_redacted": ["127.0.0.1", "::1", "localhost"],
                "dns_resolution_side": "REMOTE_PROXY",
                "dns_leak_risk": "MITIGATED",
                "doh_bypass_risk": "NOT_ESTABLISHED",
            }
        ],
        "namespaces_containers": [
            {
                "runtime": "Podman",
                "namespace_id_redacted": "netns_hash:podman01",
                "bridge_or_veth": ["podman0", "veth0"],
                "resolv_conf_mode": "HOST_STUB_BOUND",
                "egress_route_policy": "RESTRICTED_VIA_HOST_POLICY",
                "direct_dns_53_possible": False,
            }
        ],
        "local_listeners": [
            {
                "protocol": "UDP",
                "bind_address": "127.0.0.53",
                "bind_scope": "LOOPBACK_ONLY",
                "port": 53,
                "role": "SYSTEMD_RESOLVED_STUB",
                "expected_service": "systemd-resolved.service",
                "expected_pid_diagnostic_only": 1024,
                "pid_authority_note": "PID_NOT_AUTHORITY_PROOF",
            },
            {
                "protocol": "UDP",
                "bind_address": "127.0.0.1",
                "bind_scope": "LOOPBACK_ONLY",
                "port": 5335,
                "role": "UNBOUND_RECURSIVE",
                "expected_service": "unbound.service",
                "expected_pid_diagnostic_only": 2048,
                "pid_authority_note": "PID_NOT_AUTHORITY_PROOF",
            },
        ],
        "open_blockers": [],
        "egress_readiness": "EGRESS_POLICY_READY",
    }


class TestArkheLinuxDnsHostNetworkInventory(unittest.TestCase):
    """Testes fail-closed da especificação e do validador em memória."""

    contract_text: str

    @classmethod
    def setUpClass(cls) -> None:
        contract_path = REPO_ROOT / CONTRACT_REL_PATH
        if not contract_path.is_file():
            raise AssertionError(f"contrato obrigatório ausente: {CONTRACT_REL_PATH}")
        cls.contract_text = contract_path.read_text(encoding="utf-8")

    def test_contract_document_and_template_pass_fail_closed_validation(self) -> None:
        template = validate_inventory_contract(self.contract_text)
        self.assertEqual(validate_inventory_payload(template), "EGRESS_POLICY_BLOCKED")

    def test_sibling_dns_contracts_referenced_exist_in_repo(self) -> None:
        for contract_id, rel_path in SIBLING_DNS_CONTRACTS:
            with self.subTest(sibling=contract_id):
                full_path = REPO_ROOT / rel_path
                self.assertTrue(full_path.is_file(), f"contrato irmão ausente: {rel_path}")
                self.assertIn(contract_id, self.contract_text)

    def test_contract_mutations_fail_closed(self) -> None:
        mutations: list[tuple[str, Any, str]] = [
            (
                "promover_runtime_capture_performed",
                lambda s: s.replace("RUNTIME_CAPTURE=NOT_PERFORMED", "RUNTIME_CAPTURE=PERFORMED"),
                "afirmação proibida de execução ou promoção detectada: RUNTIME_CAPTURE=PERFORMED",
            ),
            (
                "promover_egress_enforcement_performed",
                lambda s: s.replace(
                    "EGRESS_ENFORCEMENT=NOT_PERFORMED", "EGRESS_ENFORCEMENT=PERFORMED"
                ),
                "afirmação proibida de execução ou promoção detectada: EGRESS_ENFORCEMENT=PERFORMED",
            ),
            (
                "promover_implementation_authorized",
                lambda s: s.replace("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
                "afirmação proibida de execução ou promoção detectada: IMPLEMENTATION=AUTHORIZED",
            ),
            (
                "promover_freeze_authorized",
                lambda s: s.replace("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
                "afirmação proibida de execução ou promoção detectada: FREEZE=AUTHORIZED",
            ),
            (
                "alterar_trava_host_network_inventory",
                lambda s: s.replace(
                    "HOST_NETWORK_INVENTORY=SPECIFIED_DRAFT",
                    "HOST_NETWORK_INVENTORY=CAPTURED",
                ),
                "afirmação proibida de execução ou promoção detectada: HOST_NETWORK_INVENTORY=CAPTURED",
            ),
            (
                "remover_invariante_dns_hni_i14",
                lambda s: s.replace("`DNS-HNI-I14`", "`DNS-HNI-I99`"),
                "tabela DNS-HNI-INVARIANTS divergente",
            ),
            (
                "remover_ameaca_dns_hni_tm_12",
                lambda s: s.replace("`DNS-HNI-TM-12`", "`DNS-HNI-TM-99`"),
                "tabela DNS-HNI-THREAT-MODEL divergente",
            ),
            (
                "fechar_bloqueio_dns_hni_b01",
                lambda s: s.replace(
                    "política de egress bloqueada. | `OPEN` |",
                    "política de egress bloqueada. | `CLOSED` |",
                ),
                "bloqueio `DNS-HNI-B01` deve permanecer OPEN",
            ),
            (
                "promover_teste_aceitacao_para_pass",
                lambda s: s.replace(
                    "6 categorias obrigatórias sem omissões. | `NOT_RUN` |",
                    "6 categorias obrigatórias sem omissões. | `PASS` |",
                ),
                "deve permanecer NOT_RUN",
            ),
            (
                "quebrar_referencia_cruzada_irmao",
                lambda s: s.replace(
                    "`ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1`",
                    "`ARKHE-LINUX-DNS-UNKNOWN-v0.1`",
                ),
                "tabela DNS-HNI-CROSS-REFERENCES divergente",
            ),
            (
                "injetar_termo_pt_pt",
                lambda s: s + "\nEste " + "fich" + "eiro foi auditado.\n",
                "termo pt-PT proibido detectado (pt-PT:fich" + "eiro)",
            ),
            (
                "injetar_sha256_fabricado",
                lambda s: s + "\n" + ("e" * 64) + "\n",
                "digest SHA-256 fabricado proibido detectado",
            ),
        ]

        for name, mutator, expected_error in mutations:
            with self.subTest(mutation=name):
                mutated = mutator(self.contract_text)
                self.assertNotEqual(mutated, self.contract_text)
                with self.assertRaisesRegex(ValueError, re.escape(expected_error)):
                    validate_inventory_contract(mutated)

    def test_valid_runtime_payload_yields_egress_policy_ready(self) -> None:
        payload = _build_valid_runtime_ready_payload()
        self.assertEqual(validate_inventory_payload(payload), "EGRESS_POLICY_READY")

    def test_validator_rejects_incomplete_payload(self) -> None:
        for missing_key in (
            "interfaces",
            "dhcp_clients",
            "vpns",
            "proxies",
            "namespaces_containers",
            "local_listeners",
            "capture",
        ):
            with self.subTest(missing=missing_key):
                payload = _build_valid_runtime_ready_payload()
                del payload[missing_key]
                with self.assertRaisesRegex(ValueError, "campos obrigatórios ausentes em raiz"):
                    validate_inventory_payload(payload)

    def test_validator_rejects_unknown_or_ambiguous_fields(self) -> None:
        payload_root = _build_valid_runtime_ready_payload()
        payload_root["extra_ambiguous_field"] = True
        with self.assertRaisesRegex(ValueError, "campos desconhecidos ou ambíguos em raiz"):
            validate_inventory_payload(payload_root)

        payload_nested = _build_valid_runtime_ready_payload()
        payload_nested["interfaces"][0]["unexpected_flag"] = "bypass"
        with self.assertRaisesRegex(
            ValueError, "campos desconhecidos ou ambíguos em interfaces\\[0\\]"
        ):
            validate_inventory_payload(payload_nested)

    def test_validator_rejects_simulated_capture_declared_as_real(self) -> None:
        payload = _build_valid_runtime_ready_payload()
        payload["capture"]["capture_origin"] = "SIMULATED"
        payload["capture"]["declared_as_real"] = True
        with self.assertRaisesRegex(ValueError, "captura simulada declarada como real"):
            validate_inventory_payload(payload)

        payload_ready = _build_valid_runtime_ready_payload()
        payload_ready["capture"]["capture_origin"] = "SIMULATED"
        payload_ready["capture"]["declared_as_real"] = False
        payload_ready["capture"]["collector_mode"] = "READ_ONLY_NOT_EXECUTED"
        payload_ready["egress_readiness"] = "EGRESS_POLICY_READY"
        with self.assertRaisesRegex(
            ValueError, "captura simulada não pode satisfazer pré-requisito EGRESS_POLICY_READY"
        ):
            validate_inventory_payload(payload_ready)

    def test_validator_rejects_egress_prerequisite_violations(self) -> None:
        # 1. Wildcard DNS listener
        p_wildcard = _build_valid_runtime_ready_payload()
        p_wildcard["local_listeners"][0]["bind_address"] = "0.0.0.0"
        p_wildcard["local_listeners"][0]["bind_scope"] = "WILDCARD"
        with self.assertRaisesRegex(ValueError, "listener DNS em wildcard proibido"):
            validate_inventory_payload(p_wildcard)

        # 2. DHCP DNS override não neutralizado
        p_dhcp = _build_valid_runtime_ready_payload()
        p_dhcp["dhcp_clients"][0]["dhcp_dns_neutralized"] = False
        with self.assertRaisesRegex(ValueError, "override DNS via DHCP não neutralizado"):
            validate_inventory_payload(p_dhcp)

        # 3. VPN split-tunnel com fallback público / DNS leak
        p_vpn = _build_valid_runtime_ready_payload()
        p_vpn["vpns"][0]["fallback_policy"] = "PUBLIC_FALLBACK"
        with self.assertRaisesRegex(ValueError, "risco de vazamento DNS ou fallback em VPN ativa"):
            validate_inventory_payload(p_vpn)

        # 4. Proxy com resolução local / DNS leak
        p_proxy = _build_valid_runtime_ready_payload()
        p_proxy["proxies"][0]["dns_resolution_side"] = "LOCAL_HOST"
        with self.assertRaisesRegex(ValueError, "risco de DNS leak em proxy"):
            validate_inventory_payload(p_proxy)

        # 5. Container com egresso direto na porta 53
        p_container = _build_valid_runtime_ready_payload()
        p_container["namespaces_containers"][0]["direct_dns_53_possible"] = True
        with self.assertRaisesRegex(
            ValueError, "container/netns com egresso DNS direto ou resolv.conf não contido"
        ):
            validate_inventory_payload(p_container)

        # 6. Bloqueios abertos com tentativa de EGRESS_POLICY_READY
        p_blockers = _build_valid_runtime_ready_payload()
        p_blockers["open_blockers"] = ["DNS-HNI-B01"]
        with self.assertRaisesRegex(ValueError, "bloqueios abertos presentes"):
            validate_inventory_payload(p_blockers)

    def test_validator_rejects_sensitive_data_leaks_and_pid_authority_abuse(self) -> None:
        # FQDN cru
        p_fqdn = _build_valid_runtime_ready_payload()
        p_fqdn["vpns"][0]["split_dns_zones_hashed"] = ["secret.corp.internal"]
        with self.assertRaisesRegex(ValueError, "FQDN cru detectado"):
            validate_inventory_payload(p_fqdn)

        # Credenciais em URL de proxy
        p_cred = _build_valid_runtime_ready_payload()
        p_cred["proxies"][0]["endpoint_redacted"] = "http://admin:s3cr3t@10.0.0.2:3128"
        with self.assertRaisesRegex(ValueError, "credencial em claro em URL"):
            validate_inventory_payload(p_cred)

        # MAC físico cru
        p_mac = _build_valid_runtime_ready_payload()
        p_mac["interfaces"][1]["mac_redacted"] = "aa:bb:cc:dd:ee:ff"
        with self.assertRaisesRegex(ValueError, "endereço MAC físico cru detectado"):
            validate_inventory_payload(p_mac)

        # redaction_applied=False
        p_redaction = _build_valid_runtime_ready_payload()
        p_redaction["capture"]["redaction_applied"] = False
        with self.assertRaisesRegex(ValueError, "redaction_applied deve ser true"):
            validate_inventory_payload(p_redaction)

        # pid_authority_note adulterada
        p_pid = copy.deepcopy(_build_valid_runtime_ready_payload())
        p_pid["local_listeners"][0]["pid_authority_note"] = "PID_IS_AUTHORITY"
        with self.assertRaisesRegex(
            ValueError, "pid_authority_note deve ser 'PID_NOT_AUTHORITY_PROOF'"
        ):
            validate_inventory_payload(p_pid)

    def test_validator_rejects_trailing_newline_in_real_runtime_sha256_fields(self) -> None:
        for field_name in ("host_profile_hash", "payload_sha256"):
            for suffix in ("\n", "\r\n"):
                with self.subTest(field=field_name, suffix=repr(suffix)):
                    payload = _build_valid_runtime_ready_payload()
                    payload["capture"][field_name] = ("a" * 64) + suffix
                    with self.assertRaisesRegex(
                        ValueError,
                        rf"capture\.{field_name} deve ser SHA-256 hex \(64 chars\) em REAL_RUNTIME",
                    ):
                        validate_inventory_payload(payload)

    def _load_inventory_schema(self) -> tuple[str, dict[str, Any]]:
        schema_path = REPO_ROOT / INVENTORY_SCHEMA_REL_PATH
        self.assertTrue(
            schema_path.is_file(),
            f"schema Draft 2020-12 obrigatório ausente: {INVENTORY_SCHEMA_REL_PATH}",
        )
        raw_text = schema_path.read_text(encoding="utf-8")
        self.assertTrue(raw_text.strip(), "schema Draft 2020-12 vazio")

        def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError(f"chave JSON duplicada detectada no schema: {key!r}")
                result[key] = value
            return result

        schema = json.loads(raw_text, object_pairs_hook=_no_dup_keys)
        self.assertIsInstance(schema, dict)
        return raw_text, schema

    def _assert_recursive_closed_objects(self, node: Any, path: str = "$") -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node:
                self.assertIs(
                    node.get("additionalProperties"),
                    False,
                    f"objeto sem additionalProperties=false em {path}",
                )
            for key, value in node.items():
                if key == "x-arkhe-contract":
                    continue
                self._assert_recursive_closed_objects(value, f"{path}.{key}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                self._assert_recursive_closed_objects(item, f"{path}[{idx}]")

    def test_inventory_json_schema_draft_2020_12_is_valid_closed_and_hygienic(self) -> None:
        raw_text, schema = self._load_inventory_schema()
        self.assertEqual(schema.get("$schema"), "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(
            schema.get("$id"),
            "urn:arkhe:os:linux:dns:host-network-inventory:json-schema:0.1.0",
        )
        self.assertEqual(schema.get("title"), "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1")
        Draft202012Validator.check_schema(schema)
        self._assert_recursive_closed_objects(schema)

        fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
        self.assertEqual(
            fabricated_hashes,
            [],
            f"digest SHA-256 fabricado proibido no schema: {fabricated_hashes}",
        )
        for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
            self.assertIsNone(
                pattern.search(raw_text),
                f"termo pt-PT proibido detectado no schema ({label})",
            )

        meta = schema.get("x-arkhe-contract")
        self.assertIsInstance(meta, dict)
        self.assertEqual(meta["contract_id"], "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1")
        self.assertEqual(meta["schema_id"], "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA")
        self.assertEqual(meta["status_locks"]["RUNTIME_CAPTURE"], "NOT_PERFORMED")
        self.assertEqual(meta["status_locks"]["IMPLEMENTATION"], "NOT_AUTHORIZED")
        self.assertEqual(meta["status_locks"]["FREEZE"], "NOT_AUTHORIZED")

    def test_inventory_json_schema_validates_markdown_template_and_runtime_payload(self) -> None:
        _, schema = self._load_inventory_schema()
        validator = Draft202012Validator(schema)

        template = validate_inventory_contract(self.contract_text)
        template_errors = list(validator.iter_errors(template))
        self.assertEqual(
            template_errors,
            [],
            f"template Markdown DNS-HNI-SCHEMA-JSON falhou no Draft202012Validator: {template_errors}",
        )

        runtime_payload = _build_valid_runtime_ready_payload()
        runtime_errors = list(validator.iter_errors(runtime_payload))
        self.assertEqual(
            runtime_errors,
            [],
            f"payload runtime válido falhou no Draft202012Validator: {runtime_errors}",
        )

    def test_inventory_json_schema_rejects_adversarial_mutations(self) -> None:
        _, schema = self._load_inventory_schema()
        validator = Draft202012Validator(schema)

        def _mut_extra_root(p: dict[str, Any]) -> None:
            p["unknown_extra"] = "bad"

        def _mut_extra_listener(p: dict[str, Any]) -> None:
            p["local_listeners"][0]["rogue_key"] = 1

        def _mut_simulated_declared_real(p: dict[str, Any]) -> None:
            p["egress_readiness"] = "EGRESS_POLICY_BLOCKED"
            p["capture"]["capture_origin"] = "SIMULATED"
            p["capture"]["declared_as_real"] = True

        def _mut_simulated_claiming_ready(p: dict[str, Any]) -> None:
            p["capture"]["capture_origin"] = "SIMULATED"
            p["capture"]["declared_as_real"] = False
            p["capture"]["collector_mode"] = "READ_ONLY_NOT_EXECUTED"

        def _mut_redaction_false(p: dict[str, Any]) -> None:
            p["capture"]["redaction_applied"] = False

        def _mut_raw_mac(p: dict[str, Any]) -> None:
            p["interfaces"][1]["mac_redacted"] = "aa:bb:cc:dd:ee:ff"

        def _mut_proxy_credentials(p: dict[str, Any]) -> None:
            p["proxies"][0]["endpoint_redacted"] = "http://admin:s3cr3t@10.0.0.2:3128"

        def _mut_pid_authority_tampered(p: dict[str, Any]) -> None:
            p["local_listeners"][0]["pid_authority_note"] = "PID_IS_AUTHORITY"

        def _mut_wildcard_dns_when_ready(p: dict[str, Any]) -> None:
            p["local_listeners"][0]["bind_scope"] = "WILDCARD"
            p["local_listeners"][0]["bind_address"] = "0.0.0.0"

        def _mut_open_blockers_when_ready(p: dict[str, Any]) -> None:
            p["open_blockers"] = ["DNS-HNI-B01"]

        cases = (
            ("extra_root_field", _mut_extra_root),
            ("extra_listener_field", _mut_extra_listener),
            ("simulated_declared_real", _mut_simulated_declared_real),
            ("simulated_claiming_ready", _mut_simulated_claiming_ready),
            ("redaction_applied_false", _mut_redaction_false),
            ("raw_mac_address", _mut_raw_mac),
            ("proxy_credentials_in_url", _mut_proxy_credentials),
            ("pid_authority_note_tampered", _mut_pid_authority_tampered),
            ("wildcard_dns_listener_when_ready", _mut_wildcard_dns_when_ready),
            ("open_blockers_when_ready", _mut_open_blockers_when_ready),
        )
        for case_name, mutator in cases:
            with self.subTest(case=case_name):
                candidate = _build_valid_runtime_ready_payload()
                mutator(candidate)
                errors = list(validator.iter_errors(candidate))
                self.assertTrue(
                    errors,
                    f"Draft202012Validator deveria rejeitar mutação adversarial {case_name}",
                )

    def test_real_runtime_sha256_delegates_to_ssot_and_rejects_trailing_newline(self) -> None:
        self.assertIs(_is_valid_sha256_hex, _ARKHE_LINUX_VERIFIER._is_valid_sha256_hex)

        for field_name in ("host_profile_hash", "payload_sha256"):
            with self.subTest(field=field_name):
                candidate = _build_valid_runtime_ready_payload()
                candidate["capture"][field_name] = f"{candidate['capture'][field_name]}\n"
                with self.assertRaisesRegex(ValueError, field_name):
                    validate_inventory_payload(candidate)

    def test_inventory_json_schema_rejects_sha256_with_trailing_newline(self) -> None:
        """Draft202012Validator direto deve rejeitar 'a'*64 + '\\n' nos campos SHA-256 de REAL_RUNTIME."""
        _, schema = self._load_inventory_schema()
        validator = Draft202012Validator(schema)
        trailing_nl_digest = ("a" * 64) + "\n"

        for field_name in ("host_profile_hash", "payload_sha256"):
            with self.subTest(field=field_name):
                candidate = _build_valid_runtime_ready_payload()
                candidate["capture"][field_name] = trailing_nl_digest
                errors = list(validator.iter_errors(candidate))
                self.assertTrue(
                    errors,
                    f"Draft202012Validator deveria rejeitar capture.{field_name} com '\\n' final",
                )


if __name__ == "__main__":
    unittest.main()
