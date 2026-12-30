"""Suíte consumidora fail-closed para ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.

Valida a especificação normativa `docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md`
(loop canônico `DF6bLBQPcZw` — ARKHE-LINUX) e falha imediatamente se o documento estiver
ausente, vazio ou adulterado — incluindo remoção ou alteração da classificação explícita,
das 17 seções obrigatórias, dos 14 invariantes (`DNS-IM-I01..DNS-IM-I14`), das 12 ameaças
do threat model (`DNS-IM-TM-01..DNS-IM-TM-12`), do baseline de pacotes e versões, das contas
de serviço, das portas/interfaces, dos arquivos/permissões, dos snippets candidatos (Unbound,
`systemd-resolved`, drop-in `systemd`, `nftables` sem `flush ruleset`), das restrições
proibidas, do plano controlado `11.1..11.4`, dos 22 testes de aceitação
(`DNS-IM-AT-001..DNS-IM-AT-022` em `NOT_RUN`), dos 12 testes negativos
(`DNS-IM-NT-001..DNS-IM-NT-012` em `NOT_RUN`), dos 16 arquivos JSON de evidência, dos 12
critérios de congelamento, das 25 chaves de estado final na Seção 17, ou se houver promoção
prematura de trava, digest SHA-256 fabricado ou termo pt-PT proibido.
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
    "**Implementação operacional:** NÃO AUTORIZADA",
    "**Testes:** NÃO EXECUTADOS",
    "**Homologação:** NÃO ESTABELECIDA",
)

REQUIRED_SECTION_HEADINGS: tuple[str, ...] = (
    "## 1. Escopo e Não Objetivos",
    "## 2. Invariantes Normativos (`DNS-IM-I01..DNS-IM-I14`) e Threat Model",
    "### 2.1 Threat Model (`DNS-IM-TM-01..DNS-IM-TM-12`)",
    "## 3. Baseline de Pacotes e Política de Versionamento",
    "## 4. Contas de Serviço",
    "## 5. Portas e Interfaces",
    "## 6. Arquivos e Permissões-Alvo",
    "## 7. Configuração Candidata do Unbound",
    "### 7.1 Restrições Obrigatórias do Unbound",
    "## 8. Configuração Candidata do `systemd-resolved`",
    "### 8.1 Justificativa Arquitetural da Integração Stub + Unbound",
    "### 8.2 Integração de `/etc/resolv.conf`",
    "## 9. Isolamento `systemd` Proposto (`SERVICE_HARDENING=PROPOSED`)",
    "## 10. Regras Candidatas `nftables` (`NFTABLES_POLICY=SPECIFIED_DRAFT`)",
    "## 11. Plano Controlado de Instalação (`PACKAGE_INSTALLATION=NOT_PERFORMED`)",
    "### 11.1 Pré-verificação de Snapshot, Repositório e Versões Candidatas",
    "### 11.2 Instalação Controlada de Pacotes e Inspeção de Unidades",
    "### 11.3 Aplicação de Configurações Candidatas, Permissões e Validação Estática",
    "### 11.4 Ativação Supervisionada, Testes e Coleta de Evidências",
    "## 12. Testes de Aceitação (`DNS-IM-AT-001..DNS-IM-AT-022` — Todos `NOT_RUN`)",
    "## 13. Testes Negativos (`DNS-IM-NT-001..DNS-IM-NT-012` — Todos `NOT_RUN`)",
    "## 14. Evidências de Instalação (`dns-installation-evidence/` — `EVIDENCE=NOT_GENERATED`)",
    "## 15. Atualização e Rollback",
    "## 16. Critérios de Congelamento (`FREEZE=NOT_AUTHORIZED`)",
    "## 17. Estado Final, Pontos de Atenção e Checklist de Auditoria",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"DNS-IM-I{i:02d}" for i in range(1, 15))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"DNS-IM-TM-{i:02d}" for i in range(1, 13))
REQUIRED_ACCEPTANCE_TESTS: tuple[str, ...] = tuple(f"DNS-IM-AT-{i:03d}" for i in range(1, 23))
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"DNS-IM-NT-{i:03d}" for i in range(1, 13))
REQUIRED_FREEZE_CRITERIA: tuple[str, ...] = tuple(f"DNS-IM-FC-{i:02d}" for i in range(1, 13))

REQUIRED_PACKAGES: tuple[tuple[str, str], ...] = (
    ("unbound", "1.24.2-1ubuntu2.4"),
    ("libunbound8", "1.24.2-1ubuntu2.4"),
    ("unbound-anchor", "1.24.2-1ubuntu2.4"),
    ("systemd", "259.5-0ubuntu3.4"),
    ("systemd-resolved", "259.5-0ubuntu3.4"),
    ("nftables", "1.1.6-1"),
    ("dnsutils", "metapacote Resolute"),
    ("bind9-dnsutils", "pacote Resolute pareado"),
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

REQUIRED_EVIDENCE_FILES: tuple[str, ...] = (
    "dns-installation-evidence/01-host-os-arch.json",
    "dns-installation-evidence/02-apt-policy-baseline.json",
    "dns-installation-evidence/03-installed-packages.json",
    "dns-installation-evidence/04-service-accounts.json",
    "dns-installation-evidence/05-file-permissions.json",
    "dns-installation-evidence/06-unbound-checkconf.json",
    "dns-installation-evidence/07-resolved-status.json",
    "dns-installation-evidence/08-resolv-conf-link.json",
    "dns-installation-evidence/09-systemd-hardening.json",
    "dns-installation-evidence/10-listening-sockets.json",
    "dns-installation-evidence/11-nftables-ruleset.json",
    "dns-installation-evidence/12-dnssec-validation.json",
    "dns-installation-evidence/13-acceptance-suite-results.json",
    "dns-installation-evidence/14-negative-suite-results.json",
    "dns-installation-evidence/15-reboot-persistence.json",
    "dns-installation-evidence/16-rollback-drill.json",
)

REQUIRED_FINAL_STATE_KEYS: tuple[str, ...] = (
    "BASE_OS=UBUNTU_26.04_LTS",
    "TARGET_ARCH=x86_64",
    "UNBOUND_VERSION=1.24.2-1ubuntu2.4",
    "SYSTEMD_RESOLVED_VERSION=259.5-0ubuntu3.4",
    "NFTABLES_VERSION=1.1.6-1",
    "PACKAGE_VERSIONS=REFERENCE_BASELINE",
    "PACKAGE_INSTALLATION=NOT_PERFORMED",
    "UNBOUND_ACCOUNT=PACKAGE_MANAGED",
    "SYSTEMD_RESOLVED_ACCOUNT=PACKAGE_MANAGED",
    "UNBOUND_LISTENER=127.0.0.1:5335",
    "SYSTEMD_STUB=127.0.0.53:53",
    "DNSSEC_VALIDATOR=UNBOUND",
    "DNSSEC_TESTS=NOT_RUN",
    "NFTABLES_POLICY=SPECIFIED_DRAFT",
    "NFTABLES_DEPLOYMENT=NOT_PERFORMED",
    "CONFIGURATION=SPECIFIED_DRAFT",
    "PERMISSIONS=TARGETS_SPECIFIED",
    "SERVICE_HARDENING=PROPOSED",
    "SPLIT_DNS=OUT_OF_SCOPE",
    "ENCRYPTED_UPSTREAM=NOT_ENABLED",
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
    "DNSSEC_TESTS=PASS",
    "DNSSEC_TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "FREEZE=AUTHORIZED",
    "PACKAGE_INSTALLATION=PERFORMED",
    "NFTABLES_DEPLOYMENT=PERFORMED",
    "EVIDENCE=GENERATED",
)

REQUIRED_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
    "https://packages.ubuntu.com/unbound",
    "1.26.3",
    "https://www.nlnetlabs.nl/projects/unbound/download/",
    "https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html",
    "https://unbound.docs.nlnetlabs.nl/en/latest/use-cases/local-stub.html",
    "APT_CANDIDATE_VERSION == APPROVED_PACKAGE_VERSION",
    "apt-mark hold",
    "unbound:unbound",
    "systemd-resolve",
    "ActionGate",
    "127.0.0.53:53",
    "::1:53",
    "127.0.0.1:5335",
    "::1:5335",
    "/run/systemd/resolve/stub-resolv.conf",
    "/etc/systemd/system/unbound.service.d/arkhe-hardening.conf",
    "CapabilityBoundingSet",
    "RootDirectory",
    "não bloqueia DoH genérico em apps",
    "snapshot Ubuntu Resolute",
    "VM descartável",
    "query logs completos",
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
    "serve-expired: no",
    "log-queries: no",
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
            raise ValueError(f"promoção prematura proibida detectada: {forbidden}")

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

    # 1. 14 invariantes DNS-IM-I01..DNS-IM-I14
    inv_rows = _extract_marked_table_rows(content, "DNS-IM-INVARIANTS")
    inv_ids = [_strip_code_ticks(row[0]) for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        raise ValueError(
            f"tabela DNS-IM-INVARIANTS divergente: esperado {list(REQUIRED_INVARIANTS)}, "
            f"obtido {inv_ids}"
        )

    # 2. 12 ameaças do threat model com consequência e enforcement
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

    # 3. Baseline de pacotes e versões
    pkg_rows = _extract_marked_table_rows(content, "DNS-IM-PACKAGES")
    pkg_pairs = [(_strip_code_ticks(row[0]), _strip_code_ticks(row[1])) for row in pkg_rows]
    if pkg_pairs != list(REQUIRED_PACKAGES):
        raise ValueError(
            f"tabela DNS-IM-PACKAGES divergente: esperado {list(REQUIRED_PACKAGES)}, "
            f"obtido {pkg_pairs}"
        )

    # 4. Arquivos e permissões-alvo
    file_rows = _extract_marked_table_rows(content, "DNS-IM-FILES")
    file_paths = [_strip_code_ticks(row[0]) for row in file_rows]
    if file_paths != list(REQUIRED_MANAGED_PATHS):
        raise ValueError(
            f"tabela DNS-IM-FILES divergente: esperado {list(REQUIRED_MANAGED_PATHS)}, "
            f"obtido {file_paths}"
        )

    # 5. Snippet candidato Unbound (sem forward-addr 127.0.0.53, sem serve-expired: yes, sem rpz:, sem log-queries: yes)
    unbound_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-UNBOUND-CONF"))
    unbound_active = [ln for ln in unbound_lines if ln and not ln.startswith("#")]
    for directive in REQUIRED_UNBOUND_DIRECTIVES:
        if directive not in unbound_active:
            raise ValueError(f"diretiva Unbound obrigatória ausente: {directive}")
    unbound_joined = "\n".join(unbound_active)
    if "127.0.0.53" in unbound_joined:
        raise ValueError("snippet Unbound não pode encaminhar para 127.0.0.53")
    if "serve-expired: yes" in unbound_joined:
        raise ValueError("snippet Unbound não pode habilitar serve-expired")
    if "log-queries: yes" in unbound_joined:
        raise ValueError("snippet Unbound não pode habilitar log-queries")
    if re.search(r"(?m)^rpz:", unbound_joined):
        raise ValueError("snippet Unbound não pode habilitar RPZ")

    # 6. Snippet candidato systemd-resolved
    resolved_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-RESOLVED-CONF"))
    resolved_active = [ln for ln in resolved_lines if ln and not ln.startswith("#")]
    for directive in REQUIRED_RESOLVED_DIRECTIVES:
        if directive not in resolved_active:
            raise ValueError(f"diretiva systemd-resolved obrigatória ausente: {directive}")

    # 7. Drop-in systemd (não sobrescrever User/Group/ExecStart/CapabilityBoundingSet/RootDirectory)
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
                f"drop-in systemd não pode sobrescrever {forbidden_key} sem inspeção prévia"
            )

    # 8. Regras candidatas nftables (table inet arkhe_dns, meta skuid "unbound", proibido flush ruleset)
    nft_lines = _extract_code_lines(_extract_marked_block(content, "DNS-IM-NFTABLES"))
    nft_active = [ln for ln in nft_lines if ln and not ln.startswith("#")]
    nft_joined = "\n".join(nft_active)
    if "table inet arkhe_dns" not in nft_joined:
        raise ValueError("snippet nftables deve declarar table inet arkhe_dns")
    if 'meta skuid "unbound"' not in nft_joined:
        raise ValueError('snippet nftables deve exigir meta skuid "unbound"')
    if "flush ruleset" in nft_joined:
        raise ValueError("snippet nftables não pode conter flush ruleset")

    # 9. 22 testes de aceitação DNS-IM-AT-001..DNS-IM-AT-022 (todos NOT_RUN)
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

    # 10. 12 testes negativos DNS-IM-NT-001..DNS-IM-NT-012 (todos NOT_RUN)
    nt_rows = _extract_marked_table_rows(content, "DNS-IM-NEGATIVE-TESTS")
    nt_ids = [_strip_code_ticks(row[0]) for row in nt_rows]
    if nt_ids != list(REQUIRED_NEGATIVE_TESTS):
        raise ValueError(
            f"tabela DNS-IM-NEGATIVE-TESTS divergente: esperado {len(REQUIRED_NEGATIVE_TESTS)} "
            f"itens, obtido {nt_ids}"
        )
    for row in nt_rows:
        status = _strip_code_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(
                f"teste negativo {row[0]} deve manter estado NOT_RUN (obtido {status})"
            )

    # 11. 16 arquivos JSON em dns-installation-evidence/
    ev_rows = _extract_marked_table_rows(content, "DNS-IM-EVIDENCE-FILES")
    ev_files = [_strip_code_ticks(row[1]) for row in ev_rows]
    if ev_files != list(REQUIRED_EVIDENCE_FILES):
        raise ValueError(
            f"tabela DNS-IM-EVIDENCE-FILES divergente: esperado {len(REQUIRED_EVIDENCE_FILES)} "
            f"arquivos JSON, obtido {ev_files}"
        )

    # 12. 12 critérios de congelamento (todos NOT_MET)
    fc_rows = _extract_marked_table_rows(content, "DNS-IM-FREEZE-CRITERIA")
    fc_ids = [_strip_code_ticks(row[0]) for row in fc_rows]
    if fc_ids != list(REQUIRED_FREEZE_CRITERIA):
        raise ValueError(
            f"tabela DNS-IM-FREEZE-CRITERIA divergente: esperado {list(REQUIRED_FREEZE_CRITERIA)}, "
            f"obtido {fc_ids}"
        )
    for row in fc_rows:
        status = _strip_code_ticks(row[-1])
        if status != "NOT_MET":
            raise ValueError(
                f"critério de congelamento {row[0]} deve manter estado NOT_MET (obtido {status})"
            )

    # 13. 25 chaves exatas de estado final na Seção 17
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
            "remover_invariante_dns_im_i14",
            lambda s: s.replace("`DNS-IM-I14`", "`DNS-IM-I99`"),
            "tabela DNS-IM-INVARIANTS divergente",
        ),
        (
            "remover_ameaca_dns_im_tm_12",
            lambda s: s.replace("`DNS-IM-TM-12`", "`DNS-IM-TM-99`"),
            "tabela DNS-IM-THREAT-MODEL divergente",
        ),
        (
            "adulterar_versao_unbound",
            lambda s: s.replace("`1.24.2-1ubuntu2.4`", "`1.26.3`", 1),
            "tabela DNS-IM-PACKAGES divergente",
        ),
        (
            "adulterar_versao_nftables",
            lambda s: s.replace("`1.1.6-1`", "`1.0.9-1`"),
            "tabela DNS-IM-PACKAGES divergente",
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
            "injetar_forward_para_127_0_0_53_no_unbound",
            lambda s: s.replace(
                "    verbosity: 1",
                "    verbosity: 1\n    forward-addr: 127.0.0.53",
            ),
            "snippet Unbound não pode encaminhar para 127.0.0.53",
        ),
        (
            "habilitar_serve_expired_no_unbound",
            lambda s: s.replace("serve-expired: no", "serve-expired: yes"),
            "diretiva Unbound obrigatória ausente: serve-expired: no",
        ),
        (
            "sobrescrever_execstart_no_dropin",
            lambda s: s.replace(
                "NoNewPrivileges=yes",
                "ExecStart=/usr/sbin/unbound\nNoNewPrivileges=yes",
            ),
            "drop-in systemd não pode sobrescrever ExecStart= sem inspeção prévia",
        ),
        (
            "remover_teste_aceitacao_dns_im_at_022",
            lambda s: s.replace("`DNS-IM-AT-022`", "`DNS-IM-AT-999`"),
            "tabela DNS-IM-ACCEPTANCE-TESTS divergente",
        ),
        (
            "promover_teste_aceitacao_para_pass",
            lambda s: s.replace(
                "arquitetura `x86_64` no host de teste. | `NOT_RUN` |",
                "arquitetura `x86_64` no host de teste. | `PASS` |",
            ),
            "deve manter estado NOT_RUN",
        ),
        (
            "remover_teste_negativo_dns_im_nt_012",
            lambda s: s.replace("`DNS-IM-NT-012`", "`DNS-IM-NT-999`"),
            "tabela DNS-IM-NEGATIVE-TESTS divergente",
        ),
        (
            "promover_teste_negativo_para_pass",
            lambda s: s.replace(
                "deve rejeitar imediatamente. | `NOT_RUN` |",
                "deve rejeitar imediatamente. | `PASS` |",
            ),
            "deve manter estado NOT_RUN",
        ),
        (
            "promover_trava_implementation_authorized",
            lambda s: s.replace("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
            "promoção prematura proibida detectada: IMPLEMENTATION=AUTHORIZED",
        ),
        (
            "promover_trava_tests_pass",
            lambda s: s.replace("TESTS=NOT_RUN", "TESTS=PASS"),
            "promoção prematura proibida detectada: TESTS=PASS",
        ),
        (
            "promover_trava_homologation_established",
            lambda s: s.replace("HOMOLOGATION=NOT_ESTABLISHED", "HOMOLOGATION=ESTABLISHED"),
            "promoção prematura proibida detectada: HOMOLOGATION=ESTABLISHED",
        ),
        (
            "promover_trava_freeze_authorized",
            lambda s: s.replace("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
            "promoção prematura proibida detectada: FREEZE=AUTHORIZED",
        ),
        (
            "promover_trava_package_installation_performed",
            lambda s: s.replace(
                "PACKAGE_INSTALLATION=NOT_PERFORMED", "PACKAGE_INSTALLATION=PERFORMED"
            ),
            "promoção prematura proibida detectada: PACKAGE_INSTALLATION=PERFORMED",
        ),
        (
            "promover_trava_nftables_deployment_performed",
            lambda s: s.replace(
                "NFTABLES_DEPLOYMENT=NOT_PERFORMED", "NFTABLES_DEPLOYMENT=PERFORMED"
            ),
            "promoção prematura proibida detectada: NFTABLES_DEPLOYMENT=PERFORMED",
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
