"""Suíte consumidora fail-closed para ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.

Valida a especificação normativa `docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md`
(loop canônico `DF6bLBQPcZw` — ARKHE-LINUX) e falha imediatamente se o documento estiver
ausente, vazio ou adulterado — incluindo remoção ou alteração da classificação explícita,
dos invariantes fundacionais (`DNS-I01..DNS-I07`) e de implementação (`DNS-IM-I01..DNS-IM-I12`),
das 9 ameaças principais (`DNS-IM-TM-01..DNS-IM-TM-09`), da matriz de pacotes corrigida
(`systemd` `259.9-0ubuntu0.1` em `resolute-updates`, `unbound` `1.24.2-1ubuntu2.4`, `nftables`
`1.1.6-1`, `bind9-dnsutils`, `ldnsutils`), da identidade e capacidades da Seção 4, do anti-loop
endurecido do Unbound na Seção 6, do manifesto de 9 campos e RFC 5011 na Seção 7, do isolamento
de zonas privadas VPN com `FALLBACK=NONE` na Seção 9, da política `nftables` sem `flush ruleset`
e sem bloqueio genérico de `tcp dport 443` na Seção 10, dos 11 campos do Evidence Ledger +
`HMAC-SHA-256` + 6 requisitos da exceção forense na Seção 11, dos vetores `12.1–12.7`, dos 24
testes (`DNS-IM-AT-001..DNS-IM-AT-024` em `NOT_RUN`), dos 14 itens do pacote de evidências, dos
15 bloqueios (`DNS-IM-B01..DNS-IM-B15`), ou das 12 chaves de estado final na Seção 13.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILE_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md")

REQUIRED_CLASSIFICATION_LINES: tuple[str, ...] = (
    "**Tipo:** Perfil de implementação do serviço DNS",
    "**Versão:** 0.1",
    "**Status:** IMPLEMENTATION_PROFILE_DRAFT",
    "**Base:** Ubuntu 26.04 LTS — Resolute",
    "**Arquitetura primária:** x86_64",
    "**Arquitetura futura:** ARM64, mediante perfil próprio",
    "**Resolver:** Unbound",
    "**Stub e integração:** systemd-resolved",
    "**Firewall:** nftables",
    "**Modo:** LOCAL_RECURSIVE",
    "**DNSSEC:** validação no Unbound",
    "**Transporte upstream:** UDP/TCP DNS",
    "**DoT/DoH/DoQ:** não habilitados nesta versão",
    "**Prevenção de bypass DoH:** `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`",
    "**Implementação operacional:** NÃO AUTORIZADA",
    "**Testes:** NÃO EXECUTADOS",
    "**Homologação:** NÃO ESTABELECIDA",
)

REQUIRED_SECTION_HEADINGS: tuple[str, ...] = (
    "## 1. Escopo, Arquitetura e Não Objetivos",
    "## 2. Invariantes Normativos e Matriz de Ameaças",
    "### 2.1 Invariantes Fundacionais de DNS (`DNS-I01..DNS-I07`)",
    "### 2.2 Invariantes de Implementação (`DNS-IM-I01..DNS-IM-I12`)",
    "### 2.3 Matriz de Ameaças Principais (`DNS-IM-TM-01..DNS-IM-TM-09`)",
    "## 3. Matriz de Pacotes de Referência (`Ubuntu 26.04 LTS — Resolute`) e Política de Versionamento",
    "## 4. Identidade, Capacidades e Sandbox `systemd` Candidato",
    "## 5. Portas, Interfaces, Arquivos e Permissões-Alvo",
    "## 6. Configuração Candidata do Unbound e Anti-Loop Endurecido",
    "## 7. Trust-Anchor Bootstrap e Manutenção via RFC 5011",
    "## 8. Configuração Candidata do `systemd-resolved` e Integração de `/etc/resolv.conf`",
    "## 9. VPN e Isolamento de Zonas Privadas",
    "## 10. Política `nftables` e Governança de DoH",
    "## 11. Privacidade, Pseudonimização e Evidence Ledger",
    "## 12. Vetores de Verificação (`12.1–12.7`), Suíte de Aceitação (`DNS-IM-AT-001..024`) e Pacote de Evidências",
    "### 12.1 Vetor 1 — Pacotes, Snapshot APT Único e Proveniência",
    "### 12.2 Vetor 2 — Identidade, Capacidades e Sandbox `systemd`/AppArmor",
    "### 12.3 Vetor 3 — Configuração Unbound, Anti-Loop Endurecido e `systemd-resolved`",
    "### 12.4 Vetor 4 — Validação DNSSEC, Trust-Anchor Bootstrap e RFC 5011",
    "### 12.5 Vetor 5 — Isolamento de Zonas Privadas VPN (`PRIVATE_ZONE`)",
    "### 12.6 Vetor 6 — Contenção `nftables` e Governança de DoH",
    "### 12.7 Vetor 7 — Privacidade, Evidence Ledger e Exceção Forense",
    "## 13. Atualização, Rollback, Bloqueios (`DNS-IM-B01..B15`) e Estado Final Normativo",
)

REQUIRED_FOUNDATIONAL_INVARIANTS: tuple[str, ...] = tuple(f"DNS-I{i:02d}" for i in range(1, 8))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"DNS-IM-I{i:02d}" for i in range(1, 13))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"DNS-IM-TM-{i:02d}" for i in range(1, 10))
REQUIRED_ACCEPTANCE_TESTS: tuple[str, ...] = tuple(f"DNS-IM-AT-{i:03d}" for i in range(1, 25))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"DNS-IM-B{i:02d}" for i in range(1, 16))

REQUIRED_PACKAGES: tuple[tuple[str, str], ...] = (
    ("unbound", "1.24.2-1ubuntu2.4"),
    ("libunbound8", "mesma fonte, binário exato a resolver"),
    ("unbound-anchor", "mesmo snapshot APT"),
    ("systemd", "259.9-0ubuntu0.1"),
    ("systemd-resolved", "259.9-0ubuntu0.1"),
    ("nftables", "1.1.6-1"),
    ("bind9-dnsutils", "mesmo snapshot APT (dig e delv)"),
    ("ldnsutils", "mesmo snapshot APT (drill)"),
)

REQUIRED_IDENTITY_CAP_LINES: tuple[str, ...] = (
    "SERVICE=unbound.service",
    "USER=unbound",
    "GROUP=unbound",
    "PRIVILEGE=UNPRIVILEGED",
    "LISTEN_PORT=5335",
    "CAP_NET_BIND_SERVICE=NOT_REQUIRED",
    "CAP_NET_ADMIN=NOT_REQUIRED",
    "CAP_SYS_ADMIN=NOT_REQUIRED",
    "CAP_NET_RAW=NOT_GRANTED_BY_DEFAULT",
    "USER=PACKAGE_MANAGED",
    "GROUP=PACKAGE_MANAGED",
    "CAPABILITIES=PACKAGE_MANAGED",
)

REQUIRED_MANAGED_PATHS: tuple[str, ...] = (
    "/etc/unbound/",
    "/etc/unbound/unbound.conf",
    "/etc/unbound/unbound.conf.d/",
    "/etc/unbound/unbound.conf.d/arkhe.conf",
    "/var/lib/unbound/",
    "/var/lib/unbound/root.key",
    "/etc/systemd/resolved.conf.d/",
    "/etc/systemd/resolved.conf.d/arkhe-dns.conf",
    "/etc/nftables.d/",
    "/etc/nftables.d/arkhe-dns.nft",
)

REQUIRED_TRUST_ANCHOR_MANIFEST_FIELDS: tuple[str, ...] = (
    "package_name",
    "package_version",
    "repository_snapshot",
    "package_signature_status",
    "package_digest_sha256",
    "trust_anchor_path",
    "trust_anchor_digest_sha256",
    "trust_anchor_source",
    "trust_anchor_reference",
)

REQUIRED_LEDGER_FIELDS: tuple[str, ...] = (
    "event_id",
    "timestamp",
    "resolver_identity",
    "client_identity_reference",
    "query_class",
    "record_type",
    "response_code",
    "dnssec_state",
    "policy_decision",
    "upstream_path_class",
    "latency_bucket",
)

REQUIRED_VPN_FAIL_CLOSED_LINES: tuple[str, ...] = (
    "PRIVATE_ZONE_QUERY=FAILED",
    "PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED",
    "FALLBACK=NONE",
)

REQUIRED_EVIDENCE_FILES: tuple[str, ...] = (
    "dns-installation-evidence/01-host-os-snapshot.json",
    "dns-installation-evidence/02-apt-policy-packages.json",
    "dns-installation-evidence/03-identity-capabilities.json",
    "dns-installation-evidence/04-systemd-apparmor-diff.json",
    "dns-installation-evidence/05-files-permissions-resolv.json",
    "dns-installation-evidence/06-unbound-antiloop-audit.json",
    "dns-installation-evidence/07-resolved-status-sockets.json",
    "dns-installation-evidence/08-trust-anchor-rfc5011.json",
    "dns-installation-evidence/09-dnssec-dig-delv-drill.json",
    "dns-installation-evidence/10-vpn-private-zone-isolation.json",
    "dns-installation-evidence/11-nftables-doh-governance.json",
    "dns-installation-evidence/12-privacy-ledger-forensic.json",
    "dns-installation-evidence/13-acceptance-suite-at001-024.json",
    "dns-installation-evidence/14-reboot-rollback-drill.json",
)

REQUIRED_FINAL_STATE_KEYS: tuple[str, ...] = (
    "SPECIFICATION=ACCEPTED",
    "IMPLEMENTATION_PROFILE=SPECIFIED_DRAFT",
    "SYSTEMD_VERSION=259.9-0ubuntu0.1",
    "PACKAGE_VERSIONS=REFERENCE_CANDIDATES",
    "PACKAGE_INSTALLATION=NOT_PERFORMED",
    "CONFIGURATION_DEPLOYMENT=NOT_PERFORMED",
    "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    "TESTS=NOT_RUN",
    "EVIDENCE=NOT_GENERATED",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_STATE_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "FREEZE=AUTHORIZED",
    "PACKAGE_INSTALLATION=PERFORMED",
    "CONFIGURATION_DEPLOYMENT=PERFORMED",
    "EVIDENCE=GENERATED",
    "DOH_BYPASS_PREVENTION=ESTABLISHED",
    "PUBLIC_RECURSION_FOR_PRIVATE_ZONE=ALLOWED",
    "259.5-0ubuntu3.4",
)

REQUIRED_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
    "resolute-updates",
    "AppArmor",
    "arkhe-hardening.conf",
    "RFC 5011",
    "preserva a última âncora válida",
    "PRIVATE_ZONE",
    "VPN_DNS_ADDRESS",
    "VPN_INTERFACE",
    "forward-first: no",
    "UNBOUND_UID",
    "VPN_IFACE",
    "VPN_DNS",
    "tcp dport 443",
    "HMAC-SHA-256(rotating_secret, canonical_fqdn)",
    "rotação versionada",
    "revogação automática",
    "expiração automática",
    "DNS-IM-B03",
    "DNS-IM-B06..DNS-IM-B11",
    "/run/systemd/resolve/stub-resolv.conf",
    "APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION",
    "apt-mark hold",
    "ActionGate",
)

REQUIRED_RESOLVED_DIRECTIVES: tuple[str, ...] = (
    "DNS=127.0.0.1:5335",
    "FallbackDNS=",
    "Domains=~.",
    "DNSSEC=no",
    "DNSOverTLS=no",
    "MulticastDNS=no",
    "LLMNR=no",
    "DNSStubListener=yes",
    "Cache=yes",
)

REQUIRED_UNBOUND_DIRECTIVES: tuple[str, ...] = (
    "interface: 127.0.0.1",
    "interface: ::1",
    "port: 5335",
    'auto-trust-anchor-file: "/var/lib/unbound/root.key"',
    "val-permissive-mode: no",
    "do-not-query-localhost: yes",
    "qname-minimisation: yes",
    "qname-minimisation-strict: no",
    "serve-expired: no",
    "log-queries: no",
    "log-replies: no",
)

FORBIDDEN_PT_PT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ficheiro", re.compile(r"\bficheiros?\b", re.IGNORECASE)),
    ("registo", re.compile(r"\bregistos?\b", re.IGNORECASE)),
    ("artefacto", re.compile(r"\bartefactos?\b", re.IGNORECASE)),
    ("controlo", re.compile(r"\bcontrolos?\b", re.IGNORECASE)),
    ("utilizador", re.compile(r"\butilizadores?\b", re.IGNORECASE)),
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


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


def _strip_code_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_profile_content(content: str) -> None:
    """Valida integralmente o perfil de implementação DNS em modo fail-closed."""
    if not content.strip():
        raise ValueError("documento de perfil vazio")

    for forbidden in FORBIDDEN_PREMATURE_STATE_TOKENS:
        if forbidden in content:
            raise ValueError(f"promoção prematura ou valor obsoleto proibido: {forbidden}")

    for line in REQUIRED_CLASSIFICATION_LINES:
        if line not in content:
            raise ValueError(f"classificação obrigatória ausente ou alterada: {line}")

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

    # 1. 7 invariantes fundacionais DNS-I01..DNS-I07
    found_rows = _extract_marked_table_rows(content, "DNS-FOUNDATIONAL-INVARIANTS")
    found_ids = [_strip_code_ticks(row[0]) for row in found_rows]
    if found_ids != list(REQUIRED_FOUNDATIONAL_INVARIANTS):
        raise ValueError(
            f"tabela DNS-FOUNDATIONAL-INVARIANTS divergente: esperado "
            f"{list(REQUIRED_FOUNDATIONAL_INVARIANTS)}, obtido {found_ids}"
        )

    # 2. 12 invariantes de implementação DNS-IM-I01..DNS-IM-I12
    inv_rows = _extract_marked_table_rows(content, "DNS-IM-INVARIANTS")
    inv_ids = [_strip_code_ticks(row[0]) for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        raise ValueError(
            f"tabela DNS-IM-INVARIANTS divergente: esperado {list(REQUIRED_INVARIANTS)}, "
            f"obtido {inv_ids}"
        )

    # 3. 9 ameaças principais com consequência e enforcement
    tm_rows = _extract_marked_table_rows(content, "DNS-IM-THREAT-MODEL")
    tm_ids = [_strip_code_ticks(row[0]) for row in tm_rows]
    if tm_ids != list(REQUIRED_THREATS):
        raise ValueError(
            f"tabela DNS-IM-THREAT-MODEL divergente: esperado {list(REQUIRED_THREATS)}, "
            f"obtido {tm_ids}"
        )
    for row in tm_rows:
        if len(row) < 4 or not row[2] or not row[3]:
            raise ValueError(f"ameaça sem consequência ou enforcement: {row}")

    # 4. Matriz de pacotes corrigida (Ubuntu 26.04 LTS — Resolute, systemd 259.9-0ubuntu0.1)
    pkg_rows = _extract_marked_table_rows(content, "DNS-IM-PACKAGES")
    pkg_pairs = [(_strip_code_ticks(row[0]), _strip_code_ticks(row[1])) for row in pkg_rows]
    if pkg_pairs != list(REQUIRED_PACKAGES):
        raise ValueError(
            f"tabela DNS-IM-PACKAGES divergente: esperado {list(REQUIRED_PACKAGES)}, "
            f"obtido {pkg_pairs}"
        )

    # 5. Identidade e capacidades (Seção 4)
    id_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-IDENTITY-CAPS"))
    id_active = [ln for ln in id_lines if ln and not ln.startswith("#")]
    for req_line in REQUIRED_IDENTITY_CAP_LINES:
        if req_line not in id_active:
            raise ValueError(f"chave de identidade/capacidade ausente na Seção 4: {req_line}")

    # 6. Drop-in systemd candidato (não sobrescrever User/Group/ExecStart/CapabilityBoundingSet/RootDirectory)
    dropin_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-SYSTEMD-DROPIN"))
    dropin_active = [ln for ln in dropin_lines if ln and not ln.startswith("#")]
    for forbidden_key in (
        "User=",
        "Group=",
        "ExecStart=",
        "CapabilityBoundingSet=",
        "RootDirectory=",
    ):
        if any(ln.startswith(forbidden_key) for ln in dropin_active):
            raise ValueError(
                f"drop-in systemd não pode sobrescrever {forbidden_key} sem comparação prévia"
            )

    # 7. Arquivos e permissões-alvo (Seção 5.2)
    file_rows = _extract_marked_table_rows(content, "DNS-IM-FILES")
    file_paths = [_strip_code_ticks(row[0]) for row in file_rows]
    if file_paths != list(REQUIRED_MANAGED_PATHS):
        raise ValueError(
            f"tabela DNS-IM-FILES divergente: esperado {list(REQUIRED_MANAGED_PATHS)}, "
            f"obtido {file_paths}"
        )

    # 8. Snippet candidato Unbound com anti-loop endurecido (Seção 6)
    unbound_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-UNBOUND-CONF"))
    unbound_active = [ln for ln in unbound_lines if ln and not ln.startswith("#")]
    for directive in REQUIRED_UNBOUND_DIRECTIVES:
        if directive not in unbound_active:
            raise ValueError(f"diretiva Unbound obrigatória ausente: {directive}")
    unbound_joined = "\n".join(unbound_active)
    if re.search(r"(?m)^forward-zone:", unbound_joined):
        raise ValueError("snippet Unbound em LOCAL_RECURSIVE não pode declarar forward-zone raiz")
    if re.search(r"forward-addr:\s*(127\.0\.0\.53|127\.0\.0\.1|::1)\b", unbound_joined):
        raise ValueError("snippet Unbound não pode apontar upstream para endereço local/loopback")
    if "127.0.0.53" in unbound_joined:
        raise ValueError("snippet Unbound não pode referenciar 127.0.0.53")
    if "serve-expired: yes" in unbound_joined:
        raise ValueError("snippet Unbound não pode habilitar serve-expired")
    if "log-queries: yes" in unbound_joined:
        raise ValueError("snippet Unbound não pode habilitar log-queries")
    if re.search(r"(?m)^rpz:", unbound_joined):
        raise ValueError("snippet Unbound não pode habilitar RPZ")

    # 9. Manifesto de 9 campos do trust-anchor bootstrap (Seção 7)
    ta_rows = _extract_marked_table_rows(content, "DNS-IM-TRUST-ANCHOR-MANIFEST")
    ta_fields = [_strip_code_ticks(row[1]) for row in ta_rows]
    if ta_fields != list(REQUIRED_TRUST_ANCHOR_MANIFEST_FIELDS):
        raise ValueError(
            f"manifesto DNS-IM-TRUST-ANCHOR-MANIFEST divergente: esperado "
            f"{list(REQUIRED_TRUST_ANCHOR_MANIFEST_FIELDS)}, obtido {ta_fields}"
        )

    # 10. Snippet candidato systemd-resolved (Seção 8)
    resolved_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-RESOLVED-CONF"))
    resolved_active = [ln for ln in resolved_lines if ln and not ln.startswith("#")]
    for directive in REQUIRED_RESOLVED_DIRECTIVES:
        if directive not in resolved_active:
            raise ValueError(f"diretiva systemd-resolved obrigatória ausente: {directive}")

    # 11. Isolamento de zonas privadas VPN (Seção 9)
    vpn_zone_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-VPN-PRIVATE-ZONE"))
    vpn_zone_active = [ln for ln in vpn_zone_lines if ln and not ln.startswith("#")]
    vpn_zone_joined = "\n".join(vpn_zone_active)
    if "forward-first: no" not in vpn_zone_joined:
        raise ValueError("zona privada VPN deve exigir forward-first: no")
    if "forward-first: yes" in vpn_zone_joined:
        raise ValueError("zona privada VPN não pode habilitar forward-first: yes")
    if "${PRIVATE_ZONE}" not in vpn_zone_joined or "${VPN_DNS_ADDRESS}" not in vpn_zone_joined:
        raise ValueError("zona privada VPN deve usar PRIVATE_ZONE e VPN_DNS_ADDRESS")

    vpn_fc_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-VPN-FAIL-CLOSED"))
    if vpn_fc_lines != list(REQUIRED_VPN_FAIL_CLOSED_LINES):
        raise ValueError(
            f"bloco DNS-IM-VPN-FAIL-CLOSED divergente: esperado "
            f"{list(REQUIRED_VPN_FAIL_CLOSED_LINES)}, obtido {vpn_fc_lines}"
        )

    # 12. Regras candidatas nftables (Seção 10: UNBOUND_UID numérico, VPN_IFACE, VPN_DNS,
    #     oifname "lo" accept, meta skuid $UNBOUND_UID, reject 853/53, sem flush ruleset, sem bloqueio 443)
    nft_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-NFTABLES"))
    nft_active = [ln for ln in nft_lines if ln and not ln.startswith("#")]
    nft_joined = "\n".join(nft_active)
    if "table inet arkhe_dns" not in nft_joined:
        raise ValueError("snippet nftables deve declarar table inet arkhe_dns")
    if 'oifname "lo" accept' not in nft_joined:
        raise ValueError('snippet nftables deve conter oifname "lo" accept')
    if "meta skuid $UNBOUND_UID udp dport 53 accept" not in nft_joined:
        raise ValueError("snippet nftables deve permitir udp dport 53 apenas para $UNBOUND_UID")
    if "meta skuid $UNBOUND_UID tcp dport 53 accept" not in nft_joined:
        raise ValueError("snippet nftables deve permitir tcp dport 53 apenas para $UNBOUND_UID")
    if "$VPN_IFACE" not in nft_joined or "$VPN_DNS" not in nft_joined:
        raise ValueError("snippet nftables deve vincular DNS privado a $VPN_IFACE e $VPN_DNS")
    if "tcp dport 853 reject" not in nft_joined:
        raise ValueError("snippet nftables deve rejeitar tcp dport 853")
    if "udp dport 53 reject" not in nft_joined or "tcp dport 53 reject" not in nft_joined:
        raise ValueError("snippet nftables deve rejeitar udp/tcp dport 53 para demais UIDs")
    if "flush ruleset" in nft_joined:
        raise ValueError("snippet nftables não pode conter flush ruleset")
    if re.search(r"tcp\s+dport\s+443\s+(drop|reject)", nft_joined):
        raise ValueError("snippet nftables não pode bloquear genericamente tcp dport 443")

    # 13. Privacidade: 11 campos do Evidence Ledger e 6 requisitos da exceção forense (Seção 11)
    ledger_rows = _extract_marked_table_rows(content, "DNS-IM-LEDGER-FIELDS")
    ledger_fields = [_strip_code_ticks(row[1]) for row in ledger_rows]
    if ledger_fields != list(REQUIRED_LEDGER_FIELDS):
        raise ValueError(
            f"tabela DNS-IM-LEDGER-FIELDS divergente: esperado {list(REQUIRED_LEDGER_FIELDS)}, "
            f"obtido {ledger_fields}"
        )

    forensic_rows = _extract_marked_table_rows(content, "DNS-IM-FORENSIC-EXCEPTION")
    if len(forensic_rows) != 6:
        raise ValueError(
            f"tabela DNS-IM-FORENSIC-EXCEPTION deve conter exatamente 6 requisitos, "
            f"obtido {len(forensic_rows)}"
        )

    # 14. 24 testes de aceitação DNS-IM-AT-001..DNS-IM-AT-024 (todos NOT_RUN)
    at_rows = _extract_marked_table_rows(content, "DNS-IM-ACCEPTANCE-TESTS")
    at_ids = [_strip_code_ticks(row[0]) for row in at_rows]
    if at_ids != list(REQUIRED_ACCEPTANCE_TESTS):
        raise ValueError(
            f"tabela DNS-IM-ACCEPTANCE-TESTS divergente: esperado {len(REQUIRED_ACCEPTANCE_TESTS)} "
            f"itens, obtido {at_ids}"
        )
    for row in at_rows:
        status = _strip_code_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(
                f"teste de aceitação {row[0]} deve manter estado NOT_RUN (obtido {status})"
            )

    # 15. 14 itens do pacote de evidências
    ev_rows = _extract_marked_table_rows(content, "DNS-IM-EVIDENCE-FILES")
    ev_files = [_strip_code_ticks(row[1]) for row in ev_rows]
    if ev_files != list(REQUIRED_EVIDENCE_FILES):
        raise ValueError(
            f"tabela DNS-IM-EVIDENCE-FILES divergente: esperado {len(REQUIRED_EVIDENCE_FILES)} "
            f"itens, obtido {ev_files}"
        )

    # 16. 15 bloqueios DNS-IM-B01..DNS-IM-B15 (DNS-IM-B03 e DNS-IM-B06..B11 devem estar OPEN)
    blocker_rows = _extract_marked_table_rows(content, "DNS-IM-BLOCKERS")
    blocker_ids = [_strip_code_ticks(row[0]) for row in blocker_rows]
    if blocker_ids != list(REQUIRED_BLOCKERS):
        raise ValueError(
            f"tabela DNS-IM-BLOCKERS divergente: esperado {list(REQUIRED_BLOCKERS)}, "
            f"obtido {blocker_ids}"
        )
    blocker_status = {_strip_code_ticks(row[0]): _strip_code_ticks(row[-1]) for row in blocker_rows}
    for gate_id in (
        "DNS-IM-B03",
        "DNS-IM-B06",
        "DNS-IM-B07",
        "DNS-IM-B08",
        "DNS-IM-B09",
        "DNS-IM-B10",
        "DNS-IM-B11",
    ):
        if blocker_status.get(gate_id) != "OPEN":
            raise ValueError(
                f"bloqueio do próximo gate {gate_id} deve permanecer OPEN "
                f"(obtido {blocker_status.get(gate_id)})"
            )

    # 17. 12 chaves exatas de estado final na Seção 13
    state_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-FINAL-STATE"))
    if state_lines != list(REQUIRED_FINAL_STATE_KEYS):
        raise ValueError(
            f"bloco DNS-IM-FINAL-STATE divergente: esperado {len(REQUIRED_FINAL_STATE_KEYS)} "
            f"chaves exatas, obtido {state_lines}"
        )


@pytest.fixture(scope="module")
def profile_text() -> str:
    profile_path = REPO_ROOT / PROFILE_REL_PATH
    assert profile_path.is_file(), f"perfil obrigatório ausente: {PROFILE_REL_PATH}"
    return profile_path.read_text(encoding="utf-8")


def test_dns_implementation_profile_passes_fail_closed_validation(profile_text: str) -> None:
    """Valida integralmente o perfil ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1."""
    validate_profile_content(profile_text)


@pytest.mark.parametrize(
    ("mutation_name", "mutator", "expected_error"),
    [
        (
            "reintroduzir_versao_antiga_systemd_259_5",
            lambda s: s.replace("259.9-0ubuntu0.1", "259.5-0ubuntu3.4", 1),
            "promoção prematura ou valor obsoleto proibido: 259.5-0ubuntu3.4",
        ),
        (
            "adulterar_versao_unbound",
            lambda s: s.replace("`1.24.2-1ubuntu2.4`", "`1.26.3`", 1),
            "tabela DNS-IM-PACKAGES divergente",
        ),
        (
            "remover_invariante_fundacional_dns_i07",
            lambda s: s.replace("`DNS-I07`", "`DNS-I99`"),
            "tabela DNS-FOUNDATIONAL-INVARIANTS divergente",
        ),
        (
            "remover_invariante_dns_im_i12",
            lambda s: s.replace("`DNS-IM-I12`", "`DNS-IM-I99`"),
            "tabela DNS-IM-INVARIANTS divergente",
        ),
        (
            "remover_ameaca_dns_im_tm_09",
            lambda s: s.replace("`DNS-IM-TM-09`", "`DNS-IM-TM-99`"),
            "tabela DNS-IM-THREAT-MODEL divergente",
        ),
        (
            "conceder_cap_net_bind_service_ao_unbound",
            lambda s: s.replace(
                "CAP_NET_BIND_SERVICE=NOT_REQUIRED", "CAP_NET_BIND_SERVICE=REQUIRED"
            ),
            "chave de identidade/capacidade ausente na Seção 4: CAP_NET_BIND_SERVICE=NOT_REQUIRED",
        ),
        (
            "sobrescrever_execstart_no_dropin",
            lambda s: s.replace(
                "NoNewPrivileges=yes",
                "ExecStart=/usr/sbin/unbound\nNoNewPrivileges=yes",
            ),
            "drop-in systemd não pode sobrescrever ExecStart= sem comparação prévia",
        ),
        (
            "remover_val_permissive_mode_no_unbound",
            lambda s: s.replace("val-permissive-mode: no", "val-permissive-mode: yes"),
            "diretiva Unbound obrigatória ausente: val-permissive-mode: no",
        ),
        (
            "injetar_forward_zone_raiz_no_unbound",
            lambda s: s.replace(
                "    verbosity: 1",
                '    verbosity: 1\nforward-zone:\n    name: "."',
            ),
            "snippet Unbound em LOCAL_RECURSIVE não pode declarar forward-zone raiz",
        ),
        (
            "injetar_upstream_127_0_0_53_no_unbound",
            lambda s: s.replace(
                "    verbosity: 1",
                "    verbosity: 1\n    forward-addr: 127.0.0.53",
            ),
            "snippet Unbound não pode apontar upstream para endereço local/loopback",
        ),
        (
            "remover_campo_manifesto_trust_anchor",
            lambda s: s.replace("`trust_anchor_reference`", "`trust_anchor_unknown`"),
            "manifesto DNS-IM-TRUST-ANCHOR-MANIFEST divergente",
        ),
        (
            "habilitar_forward_first_na_vpn",
            lambda s: s.replace("    forward-first: no", "    forward-first: yes"),
            "zona privada VPN deve exigir forward-first: no",
        ),
        (
            "alterar_fallback_vpn_para_publico",
            lambda s: s.replace(
                "PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED\nFALLBACK=NONE",
                "PUBLIC_RECURSION_FOR_PRIVATE_ZONE=DENIED\nFALLBACK=PUBLIC",
            ),
            "bloco DNS-IM-VPN-FAIL-CLOSED divergente",
        ),
        (
            "injetar_flush_ruleset_no_nftables",
            lambda s: s.replace(
                "table inet arkhe_dns {",
                "flush ruleset\ntable inet arkhe_dns {",
            ),
            "snippet nftables não pode conter flush ruleset",
        ),
        (
            "injetar_bloqueio_generico_443_no_nftables",
            lambda s: s.replace(
                "        tcp dport 853 reject with tcp reset",
                "        tcp dport 853 reject with tcp reset\n        tcp dport 443 reject with tcp reset",
            ),
            "snippet nftables não pode bloquear genericamente tcp dport 443",
        ),
        (
            "adicionar_fqdn_completo_no_evidence_ledger",
            lambda s: s.replace("`latency_bucket`", "`full_fqdn`"),
            "tabela DNS-IM-LEDGER-FIELDS divergente",
        ),
        (
            "remover_requisito_excecao_forense",
            lambda s: s.replace(
                "| 06 | Trilha de auditoria imutável | Abertura, justificativa, acessos, expiração e revogação da exceção são registrados de forma imutável. |\n",
                "",
            ),
            "tabela DNS-IM-FORENSIC-EXCEPTION deve conter exatamente 6 requisitos",
        ),
        (
            "remover_teste_aceitacao_dns_im_at_024",
            lambda s: s.replace("`DNS-IM-AT-024`", "`DNS-IM-AT-999`"),
            "tabela DNS-IM-ACCEPTANCE-TESTS divergente",
        ),
        (
            "promover_teste_aceitacao_para_pass",
            lambda s: s.replace(
                "snapshot APT único sem mistura de snapshots. | `NOT_RUN` |",
                "snapshot APT único sem mistura de snapshots. | `PASS` |",
            ),
            "deve manter estado NOT_RUN",
        ),
        (
            "fechar_bloqueio_gate_dns_im_b03",
            lambda s: s.replace(
                "`ldnsutils`). | `OPEN` |",
                "`ldnsutils`). | `CLEARED` |",
            ),
            "bloqueio do próximo gate DNS-IM-B03 deve permanecer OPEN",
        ),
        (
            "promover_doh_bypass_prevention_established",
            lambda s: s.replace(
                "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
                "DOH_BYPASS_PREVENTION=ESTABLISHED",
            ),
            "promoção prematura ou valor obsoleto proibido: DOH_BYPASS_PREVENTION=ESTABLISHED",
        ),
        (
            "promover_trava_implementation_authorized",
            lambda s: s.replace("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
            "promoção prematura ou valor obsoleto proibido: IMPLEMENTATION=AUTHORIZED",
        ),
        (
            "promover_trava_configuration_deployment_performed",
            lambda s: s.replace(
                "CONFIGURATION_DEPLOYMENT=NOT_PERFORMED",
                "CONFIGURATION_DEPLOYMENT=PERFORMED",
            ),
            "promoção prematura ou valor obsoleto proibido: CONFIGURATION_DEPLOYMENT=PERFORMED",
        ),
        (
            "promover_trava_freeze_authorized",
            lambda s: s.replace("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
            "promoção prematura ou valor obsoleto proibido: FREEZE=AUTHORIZED",
        ),
        (
            "injetar_termo_pt_pt",
            lambda s: s + "\nEste ficheiro foi validado.\n",
            "termo pt-PT proibido detectado (ficheiro)",
        ),
        (
            "injetar_sha256_fabricado",
            lambda s: s + "\n" + ("b" * 64) + "\n",
            "digest SHA-256 fabricado proibido detectado",
        ),
    ],
)
def test_profile_validator_rejects_mutations_fail_closed(
    profile_text: str,
    mutation_name: str,
    mutator,
    expected_error: str,
) -> None:
    """Comprova que qualquer regressão, remoção de trava ou adulteração falha fechado."""
    mutated = mutator(profile_text)
    assert mutated != profile_text, f"mutação {mutation_name} não alterou o conteúdo"
    with pytest.raises(ValueError, match=re.escape(expected_error)):
        validate_profile_content(mutated)
