"""Suíte consumidora fail-closed para ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.

Valida programaticamente a especificação normativa
`docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md` (loop canônico
`DF6bLBQPcZw` — ARKHE-LINUX), verifica coerência com os contratos DNS irmãos
presentes no repositório e fornece um validador determinístico em memória
(sem efeitos colaterais de rede ou sistema) para propostas de regras de egresso
DNS em modo fail-closed.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md")
EGRESS_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json"
)

SIBLING_CONTRACT_PATHS: tuple[Path, ...] = (
    Path("docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md"),
    Path("docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md"),
    Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md"),
)

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "EGRESS_POLICY=EGRESS_POLICY_PROPOSED",
    "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    "EGRESS_ENFORCEMENT=NOT_PERFORMED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_FINAL_STATE_LINES: tuple[str, ...] = (
    "EGRESS_POLICY=EGRESS_POLICY_PROPOSED",
    "HOST_NETWORK_INVENTORY_REF=ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
    "BLIND_BLOCK_TCP_DPORT_443=PROHIBITED",
    "FLUSH_RULESET=PROHIBITED",
    "UDP_TCP_53_GOVERNANCE=SPECIFIED_FAIL_CLOSED",
    "DOT_TCP_853_GOVERNANCE=SPECIFIED_FAIL_CLOSED",
    "DOQ_UDP_853_GOVERNANCE=SPECIFIED_FAIL_CLOSED",
    "DOH_443_GOVERNANCE=PROXY_ACL_EXPLICIT_ONLY",
    "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    "EGRESS_ENFORCEMENT=NOT_PERFORMED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_PROMOTION_TOKENS: tuple[str, ...] = (
    "EGRESS_POLICY=ACTIVE",
    "EGRESS_POLICY=FROZEN",
    "EGRESS_POLICY=APPROVED",
    "DOH_BYPASS_PREVENTION=ESTABLISHED",
    "EGRESS_ENFORCEMENT=PERFORMED",
    "EGRESS_ENFORCEMENT=ACTIVE",
    "EGRESS_ENFORCEMENT=ENABLED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "BLIND_BLOCK_TCP_DPORT_443=ALLOWED",
)

REQUIRED_SECTION_HEADINGS: tuple[str, ...] = (
    "## 1. Escopo, Fronteiras e Não-Objetivos",
    "## 2. Referência Obrigatória ao Inventário de Rede do Host e Reconciliação com Contratos Irmãos",
    "## 3. Invariantes Normativos (`DNS-EG-I01..DNS-EG-I14`)",
    "## 4. Matriz de Ameaças (`DNS-EG-TM-01..DNS-EG-TM-12`)",
    "## 5. Governança Normativa de Egresso DNS por Protocolo",
    "## 6. Schema Determinístico de Proposta de Política (`ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL` v0.1)",
    "## 7. Privacidade, Evidência e Fronteiras de Autoridade",
    "## 8. Critérios de Aceitação (`DNS-EG-AT-001..DNS-EG-AT-018`) e Testes Negativos (`DNS-EG-NT-001..DNS-EG-NT-010`)",
    "## 9. Bloqueios Abertos (`DNS-EG-B01..DNS-EG-B12`)",
    "## 10. Estado Final Normativo (Travas Obrigatórias)",
)

REQUIRED_INVENTORY_DOMAINS: tuple[str, ...] = (
    "interfaces",
    "namespaces",
    "sockets",
    "upstreams",
    "exceptions",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"DNS-EG-I{i:02d}" for i in range(1, 15))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"DNS-EG-TM-{i:02d}" for i in range(1, 13))
REQUIRED_ACCEPTANCE_TESTS: tuple[str, ...] = tuple(f"DNS-EG-AT-{i:03d}" for i in range(1, 19))
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"DNS-EG-NT-{i:03d}" for i in range(1, 11))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"DNS-EG-B{i:02d}" for i in range(1, 13))

REQUIRED_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1",
    "DF6bLBQPcZw",
    "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
    "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
    "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
    "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
    "AOS-NET-001",
    "AOS-EGRESS-001",
    "UDP/TCP 53",
    "TCP 853",
    "UDP 853",
    "TCP/UDP 443",
    "RFC 7858",
    "RFC 8310",
    "RFC 9250",
    "RFC 8484",
    "tcp dport 443",
    "proxy/ACL explícita",
    "UPSTREAM_TRANSPORT_UNAVAILABLE",
    "UNBOUND_UID",
    "VPN_IFACE",
    "VPN_DNS",
    "FALLBACK=NONE",
    "flush ruleset",
    "ActionGate",
    "AGI.go",
    "HMAC-SHA-256",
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
BLIND_443_RULE_RE = re.compile(r"\b(tcp|udp)\s+dport\s+443\s+(drop|reject)\b", re.IGNORECASE)
GENERIC_443_SET_RE = re.compile(r"\bdport\s*\{[^}]*\b443\b[^}]*\}\s*(drop|reject)\b", re.IGNORECASE)

RAW_FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|dev|gov|edu|mil|br|uk|de|fr|jp|internal|corp|local|lan|home|arpa|cloud|ai)\b",
    re.IGNORECASE,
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


def validate_egress_policy_document(content: str) -> None:
    """Valida integralmente ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1 em modo fail-closed."""
    if not content.strip():
        raise ValueError("documento de política de egresso DNS vazio")

    for forbidden in FORBIDDEN_PREMATURE_PROMOTION_TOKENS:
        if forbidden in content:
            raise ValueError(f"promoção prematura proibida detectada: {forbidden}")

    for lock in REQUIRED_MANDATORY_LOCKS:
        if lock not in content:
            raise ValueError(f"trava obrigatória ausente ou alterada: {lock}")

    for heading in REQUIRED_SECTION_HEADINGS:
        if heading not in content:
            raise ValueError(f"seção obrigatória ausente: {heading}")

    for token in REQUIRED_TOKENS:
        if token not in content:
            raise ValueError(f"token normativo obrigatório ausente: {token}")

    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        raise ValueError(f"digest SHA-256 fabricado proibido detectado: {fabricated_hashes[0]}")

    for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
        if pattern.search(content):
            raise ValueError(f"termo pt-PT proibido detectado ({label})")

    # 1. Domínios obrigatórios de ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1
    inv_rows = _extract_marked_table_rows(content, "DNS-EG-INVENTORY-BINDING")
    inv_domains = [_strip_ticks(row[1]) for row in inv_rows]
    if inv_domains != list(REQUIRED_INVENTORY_DOMAINS):
        raise ValueError(
            f"tabela DNS-EG-INVENTORY-BINDING divergente: esperado "
            f"{list(REQUIRED_INVENTORY_DOMAINS)}, obtido {inv_domains}"
        )

    # 2. Reconciliação com os contratos DNS irmãos e inventário
    sibling_rows = _extract_marked_table_rows(content, "DNS-EG-SIBLING-RECONCILIATION")
    sibling_refs = [_strip_ticks(row[0]) for row in sibling_rows]
    for required_ref in (
        "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
        "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
    ):
        if required_ref not in sibling_refs:
            raise ValueError(f"reconciliação obrigatória ausente para: {required_ref}")

    # 3. 14 invariantes DNS-EG-I01..DNS-EG-I14
    invariants_rows = _extract_marked_table_rows(content, "DNS-EG-INVARIANTS")
    invariant_ids = [_strip_ticks(row[0]) for row in invariants_rows]
    if invariant_ids != list(REQUIRED_INVARIANTS):
        raise ValueError(
            f"tabela DNS-EG-INVARIANTS divergente: esperado {list(REQUIRED_INVARIANTS)}, "
            f"obtido {invariant_ids}"
        )

    # 4. 12 ameaças STRIDE DNS-EG-TM-01..DNS-EG-TM-12
    threat_rows = _extract_marked_table_rows(content, "DNS-EG-THREAT-MODEL")
    threat_ids = [_strip_ticks(row[0]) for row in threat_rows]
    if threat_ids != list(REQUIRED_THREATS):
        raise ValueError(
            f"tabela DNS-EG-THREAT-MODEL divergente: esperado {list(REQUIRED_THREATS)}, "
            f"obtido {threat_ids}"
        )
    for row in threat_rows:
        if len(row) < 5 or not row[3] or not row[4]:
            raise ValueError(f"ameaça sem impacto ou controle normativo: {row}")

    # 5. Matriz de governança de protocolos (UDP/TCP 53, DoT 853, DoQ 853, DoH 443)
    proto_rows = _extract_marked_table_rows(content, "DNS-EG-PROTOCOL-MATRIX")
    proto_ports = [_strip_ticks(row[1]) for row in proto_rows]
    if proto_ports != ["UDP/TCP 53", "TCP 853", "UDP 853", "TCP/UDP 443"]:
        raise ValueError(
            f"tabela DNS-EG-PROTOCOL-MATRIX divergente: esperado "
            f"['UDP/TCP 53', 'TCP 853', 'UDP 853', 'TCP/UDP 443'], obtido {proto_ports}"
        )

    # 6. Fragmento proposto nftables (sem flush ruleset, sem bloqueio cego de 443)
    nft_lines = _extract_code_lines(_extract_marked_block(content, "DNS-EG-NFTABLES-PROPOSAL"))
    nft_active = [ln for ln in nft_lines if ln and not ln.startswith("#")]
    nft_joined = "\n".join(nft_active)
    if "table inet arkhe_dns" not in nft_joined:
        raise ValueError("proposta nftables deve declarar table inet arkhe_dns")
    if 'oifname "lo" accept' not in nft_joined:
        raise ValueError('proposta nftables deve preservar oifname "lo" accept')
    if "meta skuid $UNBOUND_UID udp dport 53 accept" not in nft_joined:
        raise ValueError("proposta nftables deve restringir udp dport 53 a $UNBOUND_UID")
    if "meta skuid $UNBOUND_UID tcp dport 53 accept" not in nft_joined:
        raise ValueError("proposta nftables deve restringir tcp dport 53 a $UNBOUND_UID")
    if "$VPN_IFACE" not in nft_joined or "$VPN_DNS" not in nft_joined:
        raise ValueError("proposta nftables deve vincular Split DNS VPN a $VPN_IFACE e $VPN_DNS")
    if "tcp dport 853 reject" not in nft_joined or "udp dport 853 reject" not in nft_joined:
        raise ValueError(
            "proposta nftables deve rejeitar DoT (TCP 853) e DoQ (UDP 853) no baseline"
        )
    if "udp dport 53 reject" not in nft_joined or "tcp dport 53 reject" not in nft_joined:
        raise ValueError("proposta nftables deve rejeitar egresso direto 53 para demais UIDs")
    if "flush ruleset" in nft_joined:
        raise ValueError("proposta nftables não pode conter flush ruleset")
    if BLIND_443_RULE_RE.search(nft_joined) or GENERIC_443_SET_RE.search(nft_joined):
        raise ValueError("proposta nftables não pode conter bloqueio cego de tcp/udp dport 443")

    # 7. Schema JSON estruturado deve ser JSON válido e passar pelo validador em memória
    schema_text = "\n".join(
        _extract_code_lines(_extract_marked_block(content, "DNS-EG-PROPOSAL-SCHEMA"))
    )
    proposal_template = json.loads(schema_text)
    validate_egress_policy_proposal(proposal_template)

    # 8. 18 critérios de aceitação DNS-EG-AT-001..DNS-EG-AT-018 (todos NOT_RUN)
    at_rows = _extract_marked_table_rows(content, "DNS-EG-ACCEPTANCE-TESTS")
    at_ids = [_strip_ticks(row[0]) for row in at_rows]
    if at_ids != list(REQUIRED_ACCEPTANCE_TESTS):
        raise ValueError(
            f"tabela DNS-EG-ACCEPTANCE-TESTS divergente: esperado {len(REQUIRED_ACCEPTANCE_TESTS)} "
            f"itens, obtido {at_ids}"
        )
    for row in at_rows:
        status = _strip_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(f"teste de aceitação {row[0]} deve manter estado NOT_RUN ({status})")

    # 9. 10 testes negativos DNS-EG-NT-001..DNS-EG-NT-010 (todos NOT_RUN)
    nt_rows = _extract_marked_table_rows(content, "DNS-EG-NEGATIVE-TESTS")
    nt_ids = [_strip_ticks(row[0]) for row in nt_rows]
    if nt_ids != list(REQUIRED_NEGATIVE_TESTS):
        raise ValueError(
            f"tabela DNS-EG-NEGATIVE-TESTS divergente: esperado {len(REQUIRED_NEGATIVE_TESTS)} "
            f"itens, obtido {nt_ids}"
        )
    for row in nt_rows:
        status = _strip_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(f"teste negativo {row[0]} deve manter estado NOT_RUN ({status})")

    # 10. 12 bloqueios DNS-EG-B01..DNS-EG-B12 (todos OPEN)
    blocker_rows = _extract_marked_table_rows(content, "DNS-EG-BLOCKERS")
    blocker_ids = [_strip_ticks(row[0]) for row in blocker_rows]
    if blocker_ids != list(REQUIRED_BLOCKERS):
        raise ValueError(
            f"tabela DNS-EG-BLOCKERS divergente: esperado {list(REQUIRED_BLOCKERS)}, "
            f"obtido {blocker_ids}"
        )
    for row in blocker_rows:
        status = _strip_ticks(row[-1])
        if status != "OPEN":
            raise ValueError(f"bloqueio {row[0]} deve permanecer OPEN (obtido {status})")

    # 11. Estado final normativo (14 chaves exatas)
    final_state_lines = _extract_code_lines(_extract_marked_block(content, "DNS-EG-FINAL-STATE"))
    if final_state_lines != list(REQUIRED_FINAL_STATE_LINES):
        raise ValueError(
            f"bloco DNS-EG-FINAL-STATE divergente: esperado {len(REQUIRED_FINAL_STATE_LINES)} "
            f"travas exatas, obtido {final_state_lines}"
        )


def _scan_for_raw_fqdns(obj: Any, path: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(obj, str):
        for match in RAW_FQDN_RE.finditer(obj):
            findings.append(f"{path}: {match.group(0)}")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            # Upstreams explicitamente pinados em perfil cifrado podem conter SNI/hostname
            if key in {"allowed_upstreams", "allowed_endpoints"}:
                continue
            findings.extend(_scan_for_raw_fqdns(value, f"{path}.{key}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_for_raw_fqdns(item, f"{path}[{idx}]"))
    return findings


def validate_egress_policy_proposal(proposal: dict[str, Any]) -> str:
    """Validador determinístico em memória (sem efeitos colaterais) para propostas de egresso DNS.

    Retorna `'EGRESS_POLICY_PROPOSED_VALID'` quando a proposta satisfaz integralmente
    todos os invariantes fail-closed de `ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1`, ou lança
    `ValueError` descritivo diante de qualquer violação.
    """
    if not isinstance(proposal, dict):
        raise ValueError("proposta de política deve ser um objeto JSON")

    if proposal.get("schema_id") != "ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL":
        raise ValueError("schema_id inválido na proposta de política de egresso")
    if proposal.get("schema_version") != "0.1":
        raise ValueError("schema_version deve ser '0.1'")
    if proposal.get("policy_id") != "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1":
        raise ValueError("policy_id deve ser 'ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1'")

    # 1. Referência obrigatória ao inventário de rede do host
    if proposal.get("host_network_inventory_ref") != "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1":
        raise ValueError(
            "referência obrigatória ausente ou inválida para "
            "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1"
        )

    inventory_domains = proposal.get("inventory_domains")
    if not isinstance(inventory_domains, dict):
        raise ValueError("bloco inventory_domains ausente ou inválido")
    for domain in REQUIRED_INVENTORY_DOMAINS:
        if domain not in inventory_domains or not isinstance(inventory_domains[domain], list):
            raise ValueError(f"domínio obrigatório do inventário ausente ou inválido: {domain}")
    if "lo" not in inventory_domains["interfaces"]:
        raise ValueError("inventário de interfaces deve incluir 'lo'")
    if not inventory_domains["namespaces"]:
        raise ValueError("inventário de namespaces não pode estar vazio")
    if not inventory_domains["sockets"]:
        raise ValueError("inventário de sockets locais não pode estar vazio")
    if not inventory_domains["upstreams"]:
        raise ValueError("inventário de upstreams não pode estar vazio")

    # 2. Travas epistêmicas e de estado obrigatórias
    locks = proposal.get("state_locks")
    if not isinstance(locks, dict):
        raise ValueError("bloco state_locks ausente ou inválido")
    expected_locks = {
        "EGRESS_POLICY": "EGRESS_POLICY_PROPOSED",
        "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
        "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    for key, expected_val in expected_locks.items():
        actual_val = locks.get(key)
        if actual_val != expected_val:
            raise ValueError(
                f"promoção indevida ou violação de trava obrigatória {key}: "
                f"esperado {expected_val!r}, obtido {actual_val!r}"
            )

    # 3. Fronteira de autoridade (ActionGate, AACA somente leitura, bloqueio de AGI.go)
    authority = proposal.get("authority")
    if not isinstance(authority, dict):
        raise ValueError("bloco authority ausente ou inválido")
    if authority.get("approved_by") != "ActionGate":
        raise ValueError("alteração de política de egresso exige mediação por ActionGate")
    mutated_by = str(authority.get("mutated_by", "")).strip()
    if not mutated_by or mutated_by.lower() in {"agi.go", "aaca"}:
        raise ValueError(f"origem de mutação proibida para política de egresso: {mutated_by!r}")
    if authority.get("aaca_mode") != "READ_ONLY_OBSERVER":
        raise ValueError("AACA deve operar estritamente em modo READ_ONLY_OBSERVER")

    # 4. Perfil ativo
    active_profile = proposal.get("active_profile")
    if active_profile not in {"LOCAL_RECURSIVE", "ENCRYPTED_FORWARDING"}:
        raise ValueError(f"perfil operacional desconhecido: {active_profile!r}")

    rules = proposal.get("rules")
    if not isinstance(rules, dict):
        raise ValueError("bloco rules ausente ou inválido")

    # 5. Regras UDP/TCP 53
    classic_53 = rules.get("classic_dns_53")
    if not isinstance(classic_53, dict):
        raise ValueError("regras classic_dns_53 ausentes ou inválidas")
    if classic_53.get("allow_direct_egress_non_unbound") is not False:
        raise ValueError("egresso direto UDP/TCP 53 para processos fora de unbound é proibido")
    if classic_53.get("allowed_uid_mode") != "NUMERIC_UNBOUND_UID":
        raise ValueError("permissão de saída DNS exige NUMERIC_UNBOUND_UID")
    if classic_53.get("plaintext_leak_allowed") is not False:
        raise ValueError("vazamento plaintext em UDP/TCP 53 é estritamente proibido")

    # 6. Regras DoT (TCP 853) e DoQ (UDP 853)
    dot = rules.get("dot_tcp_853")
    doq = rules.get("doq_udp_853")
    if not isinstance(dot, dict) or not isinstance(doq, dict):
        raise ValueError("regras dot_tcp_853 ou doq_udp_853 ausentes ou inválidas")

    for proto_name, cfg in (("DoT (TCP 853)", dot), ("DoQ (UDP 853)", doq)):
        if cfg.get("allow_silent_downgrade") is not False:
            raise ValueError(
                f"{proto_name} não pode permitir downgrade silencioso para texto claro"
            )
        if cfg.get("require_authenticated_pinned_upstreams") is not True:
            raise ValueError(f"{proto_name} exige upstreams autenticados e pinados")
        if cfg.get("enabled") is True:
            if active_profile != "ENCRYPTED_FORWARDING":
                raise ValueError(
                    f"{proto_name} só pode ser habilitado no perfil ENCRYPTED_FORWARDING"
                )
            upstreams = cfg.get("allowed_upstreams")
            if not isinstance(upstreams, list) or not upstreams:
                raise ValueError(
                    f"{proto_name} habilitado exige lista explícita de upstreams homologados"
                )
            for upstream in upstreams:
                if (
                    not isinstance(upstream, dict)
                    or not upstream.get("endpoint")
                    or not upstream.get("pin_verified")
                ):
                    raise ValueError(
                        f"upstream inválido ou sem pinning verificado em {proto_name}: {upstream!r}"
                    )

    if dot.get("enabled") is True and doq.get("enabled") is True:
        raise ValueError(
            "DoT (TCP 853) e DoQ (UDP 853) não podem ser habilitados simultaneamente por padrão"
        )

    # 7. Regras DoH (TCP/UDP 443) e proibição explícita de bloqueio cego de tcp dport 443
    doh = rules.get("doh_443")
    if not isinstance(doh, dict):
        raise ValueError("regras doh_443 ausentes ou inválidas")
    if doh.get("blind_block_tcp_dport_443") is not False:
        raise ValueError("bloqueio cego/genérico de tcp dport 443 é estritamente proibido")
    if doh.get("blind_block_udp_dport_443") is not False:
        raise ValueError("bloqueio cego/genérico de udp dport 443 é estritamente proibido")
    if doh.get("mode") != "PROXY_ACL_EXPLICIT_ONLY":
        raise ValueError(
            "governança DoH (443) deve operar exclusivamente em PROXY_ACL_EXPLICIT_ONLY"
        )
    if doh.get("allow_unauthorized_doh_bypass") is not False:
        raise ValueError("bypass DoH não autorizado é estritamente proibido")

    # 8. Split DNS / VPN
    vpn = rules.get("vpn_split_dns")
    if not isinstance(vpn, dict):
        raise ValueError("regras vpn_split_dns ausentes ou inválidas")
    if vpn.get("vpn_interface_bound") is not True:
        raise ValueError("Split DNS VPN deve estar vinculado à interface VPN")
    if vpn.get("fallback_policy") != "NONE":
        raise ValueError("Split DNS VPN exige fallback_policy='NONE'")

    # 9. Higiene de firewall (sem flush ruleset, sem bloqueio cego de 443, preservando lo)
    fw = rules.get("firewall_hygiene")
    if not isinstance(fw, dict):
        raise ValueError("bloco firewall_hygiene ausente ou inválido")
    if fw.get("table_name") != "table inet arkhe_dns":
        raise ValueError("firewall deve operar isoladamente em 'table inet arkhe_dns'")
    if fw.get("preserve_loopback") is not True:
        raise ValueError("política de firewall deve preservar loopback (lo)")
    if fw.get("contains_flush_ruleset") is not False:
        raise ValueError("flush ruleset é estritamente proibido")

    raw_rules = fw.get("raw_nft_rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValueError("raw_nft_rules ausente ou vazio")
    joined_rules = "\n".join(str(r) for r in raw_rules)
    if "flush ruleset" in joined_rules.lower():
        raise ValueError("regra nftables não pode conter flush ruleset")
    if BLIND_443_RULE_RE.search(joined_rules) or GENERIC_443_SET_RE.search(joined_rules):
        raise ValueError("regra nftables com bloqueio cego de tcp/udp dport 443 rejeitada")
    if 'oifname "lo" accept' not in joined_rules:
        raise ValueError('raw_nft_rules deve preservar oifname "lo" accept')

    # 10. Privacidade de telemetria e ausência de FQDNs crus
    telemetry = proposal.get("telemetry")
    if not isinstance(telemetry, dict):
        raise ValueError("bloco telemetry ausente ou inválido")
    if telemetry.get("log_raw_fqdns") is not False:
        raise ValueError("gravação de FQDNs crus em logs de egresso é proibida por padrão")
    if telemetry.get("pseudonymization") != "HMAC-SHA-256":
        raise ValueError("pseudonimização normativa deve ser HMAC-SHA-256")

    raw_fqdn_leaks = _scan_for_raw_fqdns(proposal)
    if raw_fqdn_leaks:
        raise ValueError(f"FQDN cru detectado na proposta de política: {raw_fqdn_leaks[0]}")

    return "EGRESS_POLICY_PROPOSED_VALID"


@pytest.fixture(scope="module")
def policy_text() -> str:
    policy_path = REPO_ROOT / POLICY_REL_PATH
    assert policy_path.is_file(), f"política obrigatória ausente: {POLICY_REL_PATH}"
    return policy_path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def base_proposal(policy_text: str) -> dict[str, Any]:
    schema_text = "\n".join(
        _extract_code_lines(_extract_marked_block(policy_text, "DNS-EG-PROPOSAL-SCHEMA"))
    )
    return json.loads(schema_text)


def test_dns_egress_policy_document_passes_fail_closed_validation(policy_text: str) -> None:
    """Valida integralmente docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md."""
    validate_egress_policy_document(policy_text)


def test_sibling_dns_contracts_exist_and_align_epistemic_locks(policy_text: str) -> None:
    """Comprova coerência entre a política de egresso e os contratos DNS irmãos no repositório."""
    for rel_path in SIBLING_CONTRACT_PATHS:
        full_path = REPO_ROOT / rel_path
        assert full_path.is_file(), f"contrato DNS irmão obrigatório ausente: {rel_path}"
        sibling_text = full_path.read_text(encoding="utf-8")
        assert "IMPLEMENTATION=NOT_AUTHORIZED" in sibling_text
        assert "FREEZE=NOT_AUTHORIZED" in sibling_text
        assert rel_path.stem in policy_text

    impl_profile_text = (REPO_ROOT / SIBLING_CONTRACT_PATHS[1]).read_text(encoding="utf-8")
    assert "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED" in impl_profile_text
    assert "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED" in policy_text
    assert "tcp dport 443" in impl_profile_text
    assert "tcp dport 443" in policy_text


@pytest.mark.parametrize(
    ("mutation_name", "mutator", "expected_error"),
    [
        (
            "promover_egress_policy_para_active",
            lambda s: s.replace("EGRESS_POLICY=EGRESS_POLICY_PROPOSED", "EGRESS_POLICY=ACTIVE"),
            "promoção prematura proibida detectada: EGRESS_POLICY=ACTIVE",
        ),
        (
            "promover_doh_bypass_prevention_para_established",
            lambda s: s.replace(
                "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
                "DOH_BYPASS_PREVENTION=ESTABLISHED",
            ),
            "promoção prematura proibida detectada: DOH_BYPASS_PREVENTION=ESTABLISHED",
        ),
        (
            "promover_egress_enforcement_para_performed",
            lambda s: s.replace("EGRESS_ENFORCEMENT=NOT_PERFORMED", "EGRESS_ENFORCEMENT=PERFORMED"),
            "promoção prematura proibida detectada: EGRESS_ENFORCEMENT=PERFORMED",
        ),
        (
            "promover_implementation_para_authorized",
            lambda s: s.replace("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
            "promoção prematura proibida detectada: IMPLEMENTATION=AUTHORIZED",
        ),
        (
            "promover_freeze_para_authorized",
            lambda s: s.replace("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
            "promoção prematura proibida detectada: FREEZE=AUTHORIZED",
        ),
        (
            "remover_referencia_host_network_inventory",
            lambda s: s.replace(
                "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
                "ARKHE-LINUX-DNS-UNKNOWN-INVENTORY-v0.1",
            ),
            "token normativo obrigatório ausente: ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
        ),
        (
            "injetar_bloqueio_cego_tcp_dport_443_no_nftables",
            lambda s: s.replace(
                "        tcp dport 853 reject with tcp reset",
                "        tcp dport 853 reject with tcp reset\n        tcp dport 443 drop",
            ),
            "proposta nftables não pode conter bloqueio cego de tcp/udp dport 443",
        ),
        (
            "injetar_flush_ruleset_no_nftables",
            lambda s: s.replace(
                "table inet arkhe_dns {",
                "flush ruleset\ntable inet arkhe_dns {",
            ),
            "proposta nftables não pode conter flush ruleset",
        ),
        (
            "remover_invariante_dns_eg_i14",
            lambda s: s.replace("| `DNS-EG-I14` |", "| `DNS-EG-I99` |"),
            "tabela DNS-EG-INVARIANTS divergente",
        ),
        (
            "remover_ameaca_dns_eg_tm_12",
            lambda s: s.replace("| `DNS-EG-TM-12` |", "| `DNS-EG-TM-99` |"),
            "tabela DNS-EG-THREAT-MODEL divergente",
        ),
        (
            "promover_teste_aceitacao_para_pass",
            lambda s: s.replace(
                "cobrindo `interfaces`, `namespaces`, `sockets`, `upstreams` e `exceptions`. | `NOT_RUN` |",
                "cobrindo `interfaces`, `namespaces`, `sockets`, `upstreams` e `exceptions`. | `PASS` |",
            ),
            "deve manter estado NOT_RUN",
        ),
        (
            "fechar_bloqueio_dns_eg_b01",
            lambda s: s.replace(
                "dos 5 domínios do inventário no ambiente alvo. | `OPEN` |",
                "dos 5 domínios do inventário no ambiente alvo. | `CLOSED` |",
            ),
            "bloqueio `DNS-EG-B01` deve permanecer OPEN",
        ),
        (
            "injetar_termo_pt_pt",
            lambda s: s + "\nEste " + "fich" + "eiro foi auditado.\n",
            "termo pt-PT proibido detectado (pt-PT:fich" + "eiro)",
        ),
        (
            "injetar_sha256_fabricado",
            lambda s: s + "\n" + ("c" * 64) + "\n",
            "digest SHA-256 fabricado proibido detectado",
        ),
    ],
)
def test_egress_policy_document_rejects_mutations_fail_closed(
    policy_text: str,
    mutation_name: str,
    mutator: Callable[[str], str],
    expected_error: str,
) -> None:
    """Comprova que qualquer remoção de trava, promoção prematura ou adulteração falha fechado."""
    mutated = mutator(policy_text)
    assert mutated != policy_text, f"mutação {mutation_name} não alterou o conteúdo"
    with pytest.raises(ValueError, match=re.escape(expected_error)):
        validate_egress_policy_document(mutated)


def test_in_memory_validator_accepts_valid_local_recursive_proposal(
    base_proposal: dict[str, Any],
) -> None:
    proposal = copy.deepcopy(base_proposal)
    assert validate_egress_policy_proposal(proposal) == "EGRESS_POLICY_PROPOSED_VALID"


def test_in_memory_validator_accepts_valid_dot_encrypted_forwarding_proposal(
    base_proposal: dict[str, Any],
) -> None:
    proposal = copy.deepcopy(base_proposal)
    proposal["active_profile"] = "ENCRYPTED_FORWARDING"
    proposal["rules"]["dot_tcp_853"]["enabled"] = True
    proposal["rules"]["dot_tcp_853"]["allowed_upstreams"] = [
        {"endpoint": "192.0.2.53:853", "sni": "dns.example.net", "pin_verified": True}
    ]
    assert validate_egress_policy_proposal(proposal) == "EGRESS_POLICY_PROPOSED_VALID"


def test_in_memory_validator_accepts_valid_doq_encrypted_forwarding_proposal(
    base_proposal: dict[str, Any],
) -> None:
    proposal = copy.deepcopy(base_proposal)
    proposal["active_profile"] = "ENCRYPTED_FORWARDING"
    proposal["rules"]["doq_udp_853"]["enabled"] = True
    proposal["rules"]["doq_udp_853"]["allowed_upstreams"] = [
        {"endpoint": "198.51.100.53:853", "sni": "doq.example.net", "pin_verified": True}
    ]
    assert validate_egress_policy_proposal(proposal) == "EGRESS_POLICY_PROPOSED_VALID"


@pytest.mark.parametrize(
    ("case_name", "mutator", "expected_error"),
    [
        (
            "bloqueio_cego_flag_tcp_dport_443",
            lambda p: p["rules"]["doh_443"].update({"blind_block_tcp_dport_443": True}),
            "bloqueio cego/genérico de tcp dport 443 é estritamente proibido",
        ),
        (
            "bloqueio_cego_flag_udp_dport_443",
            lambda p: p["rules"]["doh_443"].update({"blind_block_udp_dport_443": True}),
            "bloqueio cego/genérico de udp dport 443 é estritamente proibido",
        ),
        (
            "bloqueio_cego_regra_nft_tcp_dport_443_drop",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].append("tcp dport 443 drop"),
            "regra nftables com bloqueio cego de tcp/udp dport 443 rejeitada",
        ),
        (
            "bloqueio_cego_regra_nft_set_443_reject",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].append(
                "tcp dport { 853, 443 } reject"
            ),
            "regra nftables com bloqueio cego de tcp/udp dport 443 rejeitada",
        ),
        (
            "flush_ruleset_em_regra_nft",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].insert(0, "flush ruleset"),
            "regra nftables não pode conter flush ruleset",
        ),
        (
            "bypass_doh_nao_autorizado",
            lambda p: p["rules"]["doh_443"].update({"allow_unauthorized_doh_bypass": True}),
            "bypass DoH não autorizado é estritamente proibido",
        ),
        (
            "doh_fora_de_proxy_acl_explicita",
            lambda p: p["rules"]["doh_443"].update({"mode": "BLIND_FIREWALL_BLOCK"}),
            "governança DoH (443) deve operar exclusivamente em PROXY_ACL_EXPLICIT_ONLY",
        ),
        (
            "promocao_indevida_egress_enforcement",
            lambda p: p["state_locks"].update({"EGRESS_ENFORCEMENT": "PERFORMED"}),
            "promoção indevida ou violação de trava obrigatória EGRESS_ENFORCEMENT",
        ),
        (
            "promocao_indevida_doh_bypass_prevention",
            lambda p: p["state_locks"].update({"DOH_BYPASS_PREVENTION": "ESTABLISHED"}),
            "promoção indevida ou violação de trava obrigatória DOH_BYPASS_PREVENTION",
        ),
        (
            "promocao_indevida_implementation",
            lambda p: p["state_locks"].update({"IMPLEMENTATION": "AUTHORIZED"}),
            "promoção indevida ou violação de trava obrigatória IMPLEMENTATION",
        ),
        (
            "promocao_indevida_freeze",
            lambda p: p["state_locks"].update({"FREEZE": "AUTHORIZED"}),
            "promoção indevida ou violação de trava obrigatória FREEZE",
        ),
        (
            "ausencia_referencia_host_network_inventory",
            lambda p: p.update({"host_network_inventory_ref": ""}),
            "referência obrigatória ausente ou inválida para ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
        ),
        (
            "ausencia_dominio_namespaces_no_inventario",
            lambda p: p["inventory_domains"].pop("namespaces"),
            "domínio obrigatório do inventário ausente ou inválido: namespaces",
        ),
        (
            "egresso_direto_53_para_nao_unbound",
            lambda p: p["rules"]["classic_dns_53"].update(
                {"allow_direct_egress_non_unbound": True}
            ),
            "egresso direto UDP/TCP 53 para processos fora de unbound é proibido",
        ),
        (
            "downgrade_silencioso_dot_853",
            lambda p: p["rules"]["dot_tcp_853"].update({"allow_silent_downgrade": True}),
            "DoT (TCP 853) não pode permitir downgrade silencioso para texto claro",
        ),
        (
            "doq_habilitado_sem_pinning",
            lambda p: (
                p.update({"active_profile": "ENCRYPTED_FORWARDING"}),
                p["rules"]["doq_udp_853"].update(
                    {
                        "enabled": True,
                        "allowed_upstreams": [
                            {"endpoint": "198.51.100.53:853", "pin_verified": False}
                        ],
                    }
                ),
            ),
            "upstream inválido ou sem pinning verificado em DoQ (UDP 853)",
        ),
        (
            "dot_e_doq_simultaneos_por_padrao",
            lambda p: (
                p.update({"active_profile": "ENCRYPTED_FORWARDING"}),
                p["rules"]["dot_tcp_853"].update(
                    {
                        "enabled": True,
                        "allowed_upstreams": [{"endpoint": "192.0.2.53:853", "pin_verified": True}],
                    }
                ),
                p["rules"]["doq_udp_853"].update(
                    {
                        "enabled": True,
                        "allowed_upstreams": [
                            {"endpoint": "198.51.100.53:853", "pin_verified": True}
                        ],
                    }
                ),
            ),
            "DoT (TCP 853) e DoQ (UDP 853) não podem ser habilitados simultaneamente por padrão",
        ),
        (
            "fallback_publico_em_vpn_split_dns",
            lambda p: p["rules"]["vpn_split_dns"].update({"fallback_policy": "PUBLIC"}),
            "Split DNS VPN exige fallback_policy='NONE'",
        ),
        (
            "mutacao_por_agi_go_proibida",
            lambda p: p["authority"].update({"mutated_by": "AGI.go"}),
            "origem de mutação proibida para política de egresso",
        ),
        (
            "aaca_fora_de_somente_leitura",
            lambda p: p["authority"].update({"aaca_mode": "ACTIVE_MUTATOR"}),
            "AACA deve operar estritamente em modo READ_ONLY_OBSERVER",
        ),
        (
            "vazamento_fqdn_cru_em_log",
            lambda p: p["telemetry"].update({"log_raw_fqdns": True}),
            "gravação de FQDNs crus em logs de egresso é proibida por padrão",
        ),
    ],
)
def test_in_memory_validator_rejects_unsafe_proposals_fail_closed(
    base_proposal: dict[str, Any],
    case_name: str,
    mutator: Callable[[dict[str, Any]], Any],
    expected_error: str,
) -> None:
    """Comprova que o validador determinístico em memória rejeita propostas inseguras."""
    proposal = copy.deepcopy(base_proposal)
    mutator(proposal)
    with pytest.raises(ValueError, match=re.escape(expected_error)):
        validate_egress_policy_proposal(proposal)


# =============================================================================
# Validação JSON Schema Draft 2020-12 (ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL)
# =============================================================================


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AssertionError(f"chave JSON duplicada detectada no schema: {key!r}")
        result[key] = value
    return result


def _load_egress_proposal_schema() -> tuple[str, dict[str, Any]]:
    schema_path = REPO_ROOT / EGRESS_SCHEMA_REL_PATH
    assert schema_path.is_file(), f"schema Draft 2020-12 ausente: {EGRESS_SCHEMA_REL_PATH}"
    raw_text = schema_path.read_text(encoding="utf-8")
    assert raw_text.strip(), f"schema Draft 2020-12 vazio: {EGRESS_SCHEMA_REL_PATH}"
    parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    assert isinstance(parsed, dict)
    return raw_text, parsed


def _assert_recursive_closed_objects(node: Any, path: str = "$") -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" and "properties" in node:
            assert node.get("additionalProperties") is False, (
                f"FAIL_CLOSED: objeto em {path} deve declarar additionalProperties=false"
            )
        for key, value in node.items():
            if key in {"if", "then", "else", "not"}:
                continue
            _assert_recursive_closed_objects(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_recursive_closed_objects(item, f"{path}[{idx}]")


def test_egress_proposal_json_schema_draft_2020_12_is_valid_closed_and_hygienic() -> None:
    """Valida o JSON Schema Draft 2020-12 individual de ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL."""
    raw_text, schema = _load_egress_proposal_schema()
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    assert schema.get("$id") == "urn:arkhe:os:linux:dns:egress-policy-proposal:json-schema:0.1.0"
    assert schema.get("title") == "ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1"
    Draft202012Validator.check_schema(schema)
    _assert_recursive_closed_objects(schema)

    fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
    assert fabricated_hashes == [], (
        f"digest SHA-256 fabricado proibido no schema: {fabricated_hashes}"
    )
    for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
        assert pattern.search(raw_text) is None, (
            f"termo pt-PT proibido detectado no schema ({label})"
        )

    meta = schema.get("x-arkhe-contract")
    assert isinstance(meta, dict)
    assert meta["contract_id"] == "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1"
    assert meta["schema_id"] == "ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL"
    assert meta["host_network_inventory_ref"] == "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1"
    assert meta["status_locks"]["EGRESS_POLICY"] == "EGRESS_POLICY_PROPOSED"
    assert meta["status_locks"]["DOH_BYPASS_PREVENTION"] == "NOT_ESTABLISHED"
    assert meta["status_locks"]["EGRESS_ENFORCEMENT"] == "NOT_PERFORMED"
    assert meta["status_locks"]["IMPLEMENTATION"] == "NOT_AUTHORIZED"
    assert meta["status_locks"]["FREEZE"] == "NOT_AUTHORIZED"


def test_egress_proposal_json_schema_validates_markdown_template_and_encrypted_variants(
    base_proposal: dict[str, Any],
) -> None:
    """Aceita o template Markdown DNS-EG-PROPOSAL-SCHEMA e variantes DoT/DoQ pinadas."""
    _, schema = _load_egress_proposal_schema()
    validator = Draft202012Validator(schema)

    template_errors = list(validator.iter_errors(base_proposal))
    assert template_errors == [], (
        f"template Markdown DNS-EG-PROPOSAL-SCHEMA falhou no Draft202012Validator: {template_errors}"
    )

    dot_proposal = copy.deepcopy(base_proposal)
    dot_proposal["active_profile"] = "ENCRYPTED_FORWARDING"
    dot_proposal["rules"]["dot_tcp_853"]["enabled"] = True
    dot_proposal["rules"]["dot_tcp_853"]["allowed_upstreams"] = [
        {"endpoint": "192.0.2.53:853", "sni": "dns.example.net", "pin_verified": True}
    ]
    assert list(validator.iter_errors(dot_proposal)) == []

    doq_proposal = copy.deepcopy(base_proposal)
    doq_proposal["active_profile"] = "ENCRYPTED_FORWARDING"
    doq_proposal["rules"]["doq_udp_853"]["enabled"] = True
    doq_proposal["rules"]["doq_udp_853"]["allowed_upstreams"] = [
        {"endpoint": "198.51.100.53:853", "sni": "doq.example.net", "pin_verified": True}
    ]
    assert list(validator.iter_errors(doq_proposal)) == []


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        (
            "extra_root_field",
            lambda p: p.__setitem__("unexpected_field", True),
        ),
        (
            "extra_state_lock_field",
            lambda p: p["state_locks"].__setitem__("EXTRA_LOCK", "OPEN"),
        ),
        (
            "blind_block_tcp_dport_443_flag",
            lambda p: p["rules"]["doh_443"].__setitem__("blind_block_tcp_dport_443", True),
        ),
        (
            "blind_block_udp_dport_443_flag",
            lambda p: p["rules"]["doh_443"].__setitem__("blind_block_udp_dport_443", True),
        ),
        (
            "blind_block_tcp_dport_443_raw_nft",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].append("tcp dport 443 drop"),
        ),
        (
            "blind_block_set_443_raw_nft",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].append(
                "tcp dport { 853, 443 } reject"
            ),
        ),
        (
            "flush_ruleset_raw_nft",
            lambda p: p["rules"]["firewall_hygiene"]["raw_nft_rules"].insert(0, "flush ruleset"),
        ),
        (
            "missing_loopback_interface",
            lambda p: p["inventory_domains"].__setitem__("interfaces", ["eth0", "wg0"]),
        ),
        (
            "doq_without_pin_verified",
            lambda p: (
                p.update({"active_profile": "ENCRYPTED_FORWARDING"}),
                p["rules"]["doq_udp_853"].update(
                    {
                        "enabled": True,
                        "allowed_upstreams": [
                            {"endpoint": "198.51.100.53:853", "pin_verified": False}
                        ],
                    }
                ),
            ),
        ),
        (
            "dot_enabled_in_local_recursive",
            lambda p: p["rules"]["dot_tcp_853"].update(
                {"enabled": True, "allowed_upstreams": ["upstream_pin:dot_01"]}
            ),
        ),
        (
            "simultaneous_dot_and_doq",
            lambda p: (
                p.update({"active_profile": "ENCRYPTED_FORWARDING"}),
                p["rules"]["dot_tcp_853"].update(
                    {
                        "enabled": True,
                        "allowed_upstreams": [{"endpoint": "192.0.2.53:853", "pin_verified": True}],
                    }
                ),
                p["rules"]["doq_udp_853"].update(
                    {
                        "enabled": True,
                        "allowed_upstreams": [
                            {"endpoint": "198.51.100.53:853", "pin_verified": True}
                        ],
                    }
                ),
            ),
        ),
        (
            "raw_fqdn_in_inventory_upstreams",
            lambda p: p["inventory_domains"]["upstreams"].append("resolver.corp.internal"),
        ),
        (
            "mutation_by_agi_go",
            lambda p: p["authority"].__setitem__("mutated_by", "AGI.go"),
        ),
        (
            "premature_egress_enforcement",
            lambda p: p["state_locks"].__setitem__("EGRESS_ENFORCEMENT", "PERFORMED"),
        ),
        (
            "log_raw_fqdns_enabled",
            lambda p: p["telemetry"].__setitem__("log_raw_fqdns", True),
        ),
    ],
)
def test_egress_proposal_json_schema_rejects_adversarial_mutations(
    base_proposal: dict[str, Any],
    case_name: str,
    mutator: Callable[[dict[str, Any]], Any],
) -> None:
    """Rejeita mutações adversariais diretamente via jsonschema.Draft202012Validator."""
    _, schema = _load_egress_proposal_schema()
    validator = Draft202012Validator(schema)
    candidate = copy.deepcopy(base_proposal)
    mutator(candidate)
    errors = list(validator.iter_errors(candidate))
    assert errors, f"Draft202012Validator deveria rejeitar mutação adversarial {case_name}"
